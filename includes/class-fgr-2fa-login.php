<?php
defined( 'ABSPATH' ) || exit;

/**
 * Steuert den 2FA-Login-Ablauf.
 *
 * Ablauf:
 * 1. WordPress prüft Benutzername und Passwort (Filter "authenticate")
 * 2. Ganz am Ende dieses Filters: Anmeldung gültig + 2FA nötig → hier geht es nur mit Code weiter.
 *    - wp-login.php: Code-Formular direkt als POST-Antwort (kein Redirect!)
 *    - andere Login-Formulare (z. B. WooCommerce „Mein Konto“): Weitergabe an das Code-Formular
 *    - XML-RPC, REST, AJAX: Ablehnung (Anwendungspasswörter funktionieren weiter)
 * 3. User gibt Code ein → POST auf wp-login.php (login_init) → Code prüfen → einloggen
 *
 * Bewusst am "authenticate"-Filter und nicht an login_init: Durch ihn läuft jede Anmeldung mit
 * Passwort, egal über welche URL, mit welchen Parametern oder über welches Formular.
 *
 * Kein Redirect bedeutet: Browser wertet die Seite als Nutzeraktion →
 * Fokus ist echt → Paste funktioniert ohne extra Mausklick.
 */
class FGR_2FA_Login {

    public function __construct() {
        add_filter( 'authenticate', [ $this, 'require_code' ], PHP_INT_MAX, 3 );
        add_action( 'login_init',  [ $this, 'handle_login_init' ], 1 );
        add_action( 'admin_init',  [ $this, 'enforce_setup' ] );
    }

    // =========================================================
    // Nach der Passwort-Prüfung: Code verlangen
    // =========================================================

    /**
     * Letzter Filter in wp_authenticate(). Gibt den Benutzer nur zurück, wenn kein Code nötig ist.
     *
     * @param null|WP_User|WP_Error $user
     * @param string                $username
     * @param string                $password
     * @return null|WP_User|WP_Error
     */
    public function require_code( $user, $username = '', $password = '' ) {
        if ( ! $user instanceof WP_User )                                        return $user; // Anmeldung ohnehin abgelehnt
        if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() )               return $user;
        if ( '' === (string) $username && '' === (string) $password )            return $user; // Bestehende Sitzung (Cookie), kein Passwort-Login
        if ( ! self::requires_2fa( $user ) )                                     return $user; // Keine 2FA für diese Rolle
        if ( ! FGR_2FA_Auth::is_enabled( $user->ID ) )                           return $user; // 2FA noch nicht eingerichtet

        // Schnittstellen können kein Code-Formular anzeigen. Passt das Konto-Passwort nicht, wurde
        // anders angemeldet (z. B. Anwendungspasswort) – das ist für Schnittstellen vorgesehen.
        if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
            return wp_check_password( (string) $password, $user->user_pass, $user->ID ) ? self::code_required_error() : $user;
        }

        $on_login_page = did_action( 'login_init' ) && function_exists( 'login_header' );
        if ( ! $on_login_page && ( self::is_ajax() || headers_sent() || ! did_action( 'wp_authenticate' ) ) ) {
            // AJAX-Login oder Code, der nur das Passwort prüft (wp_authenticate() ohne wp_signon())
            return self::code_required_error();
        }

        $token = bin2hex( random_bytes( 16 ) );
        set_transient( 'fgr_2fa_pending_' . $token, $user->ID, 600 );

        $method = FGR_2FA_Auth::get_method( $user->ID );
        if ( $method === 'email' ) {
            FGR_2FA_Auth::email_send_code( $user->ID );
        }

        if ( $on_login_page ) {
            // Formular DIREKT als POST-Antwort rendern (kein Redirect!), ruft exit auf
            $redir = isset( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] )
                ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) )
                : '';
            $this->render_form( $user->ID, $token, $method, $redir ?: admin_url(), '' );
        }

        $this->render_handoff( $token );
    }

    private static function is_ajax(): bool {
        return wp_doing_ajax() || wp_is_json_request()
            || 'xmlhttprequest' === strtolower( (string) ( $_SERVER['HTTP_X_REQUESTED_WITH'] ?? '' ) );
    }

    private static function code_required_error(): WP_Error {
        return new WP_Error(
            'fgr_2fa_required',
            sprintf(
                'Für dieses Konto ist die Zwei-Faktor-Anmeldung aktiv. Bitte melde dich über die <a href="%s">Anmeldeseite</a> an.',
                esc_url( wp_login_url() )
            )
        );
    }

    /**
     * Anmeldung über ein anderes Formular als wp-login.php: an das Code-Formular weitergeben.
     * Per POST, damit der Token nicht in Browser-Verlauf und Logs landet. Danach geht es zurück
     * zu der Seite, von der die Anmeldung kam.
     */
    private function render_handoff( string $token ): void {
        $back = '';
        foreach ( [ 'redirect', 'redirect_to' ] as $key ) { // "redirect" = WooCommerce
            if ( ! $back && isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ) {
                $back = esc_url_raw( wp_unslash( $_POST[ $key ] ) );
            }
        }
        $back = wp_validate_redirect( $back ?: (string) wp_get_raw_referer(), home_url( '/' ) );

        nocache_headers();
        header( 'Content-Type: text/html; charset=' . get_option( 'blog_charset' ) );
        ?><!doctype html>
<html lang="de">
<head>
<meta charset="<?php echo esc_attr( get_option( 'blog_charset' ) ); ?>">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>Zwei-Faktor-Authentifizierung</title>
</head>
<body style="font-family:system-ui,sans-serif;text-align:center;padding:60px 20px">
<form id="fgr2fa" method="post" action="<?php echo esc_url( wp_login_url() ); ?>">
    <input type="hidden" name="action"      value="fgr_2fa">
    <input type="hidden" name="fgr_token"   value="<?php echo esc_attr( $token ); ?>">
    <input type="hidden" name="redirect_to" value="<?php echo esc_attr( $back ); ?>">
    <p>Für dieses Konto ist die Zwei-Faktor-Anmeldung aktiv.</p>
    <button type="submit">Weiter zur Code-Eingabe</button>
</form>
<script>document.getElementById( 'fgr2fa' ).submit();</script>
</body>
</html><?php
        exit;
    }

    // =========================================================
    // Code-Formular (POST auf wp-login.php mit action=fgr_2fa)
    // =========================================================

    public function handle_login_init(): void {
        if ( 'fgr_2fa' === ( $_REQUEST['action'] ?? '' ) ) {
            $this->handle_2fa_page();
        }
    }

    // =========================================================
    // 2FA-Seite: Formular zeigen oder Code prüfen
    // =========================================================

    private function handle_2fa_page(): void {
        // Token nur per POST akzeptieren: als GET-Parameter würde er in Browser-Verlauf
        // und Server-/Proxy-Logs landen. Die einzigen Einstiegspunkte sind das Code-Formular
        // (POST) und der „Neuen Code senden"-Button (ebenfalls POST, siehe render_form()).
        $token   = sanitize_key( wp_unslash( $_POST['fgr_token'] ?? '' ) );
        $redir   = esc_url_raw( wp_unslash( $_POST['redirect_to'] ?? admin_url() ) );
        $user_id = (int) get_transient( 'fgr_2fa_pending_' . $token );

        if ( ! $user_id || ! $token ) {
            wp_safe_redirect( self::is_interim() ? add_query_arg( 'interim-login', '1', wp_login_url() ) : wp_login_url() );
            exit;
        }

        $method = FGR_2FA_Auth::get_method( $user_id );

        // Code-Übermittlung verarbeiten
        if ( isset( $_POST['fgr_2fa_submit'] ) ) {
            check_admin_referer( 'fgr_2fa_verify_' . $token, 'fgr_2fa_nonce' );
            $code = sanitize_text_field( wp_unslash( $_POST['fgr_2fa_code'] ?? '' ) );
            $this->verify_and_login( $user_id, $token, $code, $method, $redir );
            return;
        }

        // Neuen E-Mail-Code senden (auf explizite Anfrage über den „Neuen Code senden"-Button)
        if ( isset( $_POST['fgr_2fa_resend'] ) ) {
            check_admin_referer( 'fgr_2fa_resend_' . $token, 'fgr_2fa_resend_nonce' );
            if ( $method === 'email' ) {
                FGR_2FA_Auth::email_send_code( $user_id );
            }
        }

        $this->render_form( $user_id, $token, $method, $redir, '' );
    }

    // =========================================================
    // Code prüfen und einloggen
    // =========================================================

    private function verify_and_login( int $user_id, string $token, string $code, string $method, string $redir ): void {
        // Nutzerbezogenes Limit (unabhängig vom Token): verhindert, dass ein Angreifer das
        // Pro-Token-Limit unten durch beliebig viele neue Login-Versuche umgeht.
        if ( FGR_2FA_Auth::login_rate_limited( $user_id ) ) {
            delete_transient( 'fgr_2fa_pending_' . $token );
            $this->render_form( $user_id, $token, $method, $redir, 'Zu viele Fehlversuche. Bitte versuche es in 15 Minuten erneut.' );
            return;
        }

        $attempts_key = 'fgr_2fa_attempts_' . $token;
        $attempts     = (int) get_transient( $attempts_key );

        if ( $attempts >= 5 ) {
            delete_transient( 'fgr_2fa_pending_' . $token );
            delete_transient( $attempts_key );
            $this->render_form( $user_id, $token, $method, $redir, 'Zu viele Fehlversuche. Bitte melde dich erneut an.' );
            return;
        }

        $verified = false;
        $error    = '';
        $clean    = preg_replace( '/[\s\-]/', '', $code );

        if ( strlen( $clean ) === 8 ) {
            $verified = FGR_2FA_Auth::backup_verify( $user_id, $code );
            if ( ! $verified ) $error = 'Ungültiger Backup-Code.';
        } elseif ( $method === 'totp' ) {
            $secret   = FGR_2FA_Auth::get_totp_secret( $user_id );
            $verified = FGR_2FA_Auth::totp_verify( $user_id, $secret, $code );
            if ( ! $verified ) $error = 'Ungültiger Code. Bitte prüfe die Uhrzeit auf deinem Gerät.';
        } elseif ( $method === 'email' ) {
            $verified = FGR_2FA_Auth::email_verify_code( $user_id, $code );
            if ( ! $verified ) $error = 'Ungültiger oder abgelaufener Code.';
        } else {
            $error = 'Unbekannte 2FA-Methode.';
        }

        if ( $verified ) {
            delete_transient( 'fgr_2fa_pending_' . $token );
            delete_transient( $attempts_key );
            FGR_2FA_Auth::login_clear_failures( $user_id );
            $user = get_user_by( 'id', $user_id );
            wp_set_auth_cookie( $user_id, false );
            do_action( 'wp_login', $user->user_login, $user );

            // Kleines Login-Fenster: Erfolgsseite wie WordPress statt Redirect,
            // sonst lädt das Backend im Fenster und es schließt sich nicht.
            if ( self::is_interim() ) {
                $this->render_interim_success();
            }

            wp_safe_redirect( $redir );
            exit;
        }

        set_transient( $attempts_key, $attempts + 1, 600 );
        FGR_2FA_Auth::login_register_failure( $user_id );
        $this->render_form( $user_id, $token, $method, $redir, $error );
    }

    // =========================================================
    // Formular rendern
    // =========================================================

    private function render_form( int $user_id, string $token, string $method, string $redir, string $error ): void {
        nocache_headers();

        $wp_error = $error ? new WP_Error( 'fgr_2fa_error', esc_html( $error ) ) : null;

        $message = ( $method === 'email' )
            ? '<p class="message">Ein 6-stelliger Code wurde an deine E-Mail-Adresse gesendet.</p>'
            : '<p class="message">Gib den aktuellen Code aus deiner Authenticator-App ein.</p>';

        // login_init läuft vor wp-login.php's eigener Zuweisung von $interim_login
        if ( self::is_interim() ) {
            global $interim_login;
            $interim_login = true;
        }
        $login_url = self::is_interim() ? add_query_arg( 'interim-login', '1', wp_login_url() ) : wp_login_url();

        login_header( 'Zwei-Faktor-Authentifizierung', $message, $wp_error );
        ?>

        <form name="fgr2fa" id="loginform" action="" method="post">
            <p>
                <label for="fgr_2fa_code">Sicherheitscode</label>
                <span class="fgr-2fa-code-wrap">
                <input type="text" id="fgr_2fa_code" name="fgr_2fa_code"
                       class="input" size="20" autofocus
                       inputmode="numeric" autocomplete="one-time-code"
                       maxlength="9" value=""
                       style="text-align:center;font-size:22px;letter-spacing:8px;font-family:monospace">
                </span>
            </p>
            <p style="text-align:right;margin-top:-6px">
                <a href="#" id="fgr-backup-toggle" style="font-size:12px">Backup-Code verwenden</a>
            </p>

            <input type="hidden" name="action"      value="fgr_2fa">
            <input type="hidden" name="fgr_token"   value="<?php echo esc_attr( $token ); ?>">
            <input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redir ); ?>">
            <?php if ( self::is_interim() ) : ?>
            <input type="hidden" name="interim-login" value="1">
            <?php endif; ?>
            <?php wp_nonce_field( 'fgr_2fa_verify_' . $token, 'fgr_2fa_nonce' ); ?>

            <p class="submit">
                <input type="submit" name="fgr_2fa_submit" value="Bestätigen"
                       class="button button-primary button-large">
            </p>
        </form>

        <p id="nav">
            <?php if ( $method === 'email' ) : ?>
            <form method="post" action="<?php echo esc_url( $login_url ); ?>" style="display:inline">
                <input type="hidden" name="action"          value="fgr_2fa">
                <input type="hidden" name="fgr_token"       value="<?php echo esc_attr( $token ); ?>">
                <input type="hidden" name="redirect_to"     value="<?php echo esc_attr( $redir ); ?>">
                <input type="hidden" name="fgr_2fa_resend"  value="1">
                <?php if ( self::is_interim() ) : ?>
                <input type="hidden" name="interim-login"   value="1">
                <?php endif; ?>
                <?php wp_nonce_field( 'fgr_2fa_resend_' . $token, 'fgr_2fa_resend_nonce' ); ?>
                <button type="submit" class="fgr-2fa-link-button">Neuen Code senden</button>
            </form>
            &nbsp;|&nbsp;
            <?php endif; ?>
            <a href="<?php echo esc_url( $login_url ); ?>">← Zurück zur Anmeldung</a>
        </p>
        <style>
        .fgr-2fa-link-button{background:none;border:none;padding:0;margin:0;color:#2271b1;text-decoration:underline;cursor:pointer;font-size:13px;font-family:inherit;vertical-align:baseline}
        .fgr-2fa-link-button:hover{color:#135e96}
        .fgr-2fa-code-wrap{display:block;position:relative;margin-bottom:16px}
        .login form .fgr-2fa-code-wrap .input{margin:0}
        .login form.fgr-2fa-busy .fgr-2fa-code-wrap .input{color:#a7aaad;background:#f6f7f7;border-color:#dcdcde;box-shadow:none;cursor:default;caret-color:transparent}
        .fgr-2fa-busy .fgr-2fa-code-wrap::after{content:"";position:absolute;top:50%;left:calc(50% + 76px);width:16px;height:16px;margin-top:-8px;box-sizing:border-box;border:2px solid #dcdcde;border-top-color:#2271b1;border-radius:50%;animation:fgr-2fa-spin .7s linear infinite}
        @keyframes fgr-2fa-spin{to{transform:rotate(360deg)}}
        </style>

        <script>
        ( function () {
            // Fokus nach 300ms setzen – läuft nach WP-eigenem wp_attempt_focus (200ms)
            setTimeout( function () {
                var el = document.getElementById( 'fgr_2fa_code' );
                if ( el ) { el.focus(); el.select(); }
            }, 300 );

            // Automatisch absenden, sobald 6 Ziffern im Feld stehen (getippt, eingefügt oder Autofill).
            // Bindestriche werden bewusst nicht entfernt: "1234-56" ist ein angefangener Backup-Code.
            var form   = document.getElementById( 'loginform' );
            var code   = document.getElementById( 'fgr_2fa_code' );
            var button = form.querySelector( '[name="fgr_2fa_submit"]' );
            var sent   = false;

            code.addEventListener( 'input', function () {
                if ( sent || code.dataset.backup === '1' ) return;
                var digits = code.value.replace( /\s/g, '' );
                if ( /^\d{6}$/.test( digits ) ) {
                    code.value = digits;
                    // click() statt form.submit(): nur so wird der Name des Buttons mitgesendet
                    button.click();
                }
            } );

            // Codes gelten nur einmal – zweites Absenden (z. B. zusätzlich Enter) verhindern
            form.addEventListener( 'submit', function ( e ) {
                if ( sent ) { e.preventDefault(); return; }
                setBusy( true );
            } );
            window.addEventListener( 'pageshow', function () { setBusy( false ); } );

            // Code ausgrauen und Loader zeigen. readOnly statt disabled: sonst würde der Code nicht mitgesendet.
            function setBusy( busy ) {
                sent          = busy;
                code.readOnly = busy;
                form.classList.toggle( 'fgr-2fa-busy', busy );
                form.setAttribute( 'aria-busy', busy ? 'true' : 'false' );
            }

            document.getElementById( 'fgr-backup-toggle' ).addEventListener( 'click', function ( e ) {
                e.preventDefault();
                var inp   = document.getElementById( 'fgr_2fa_code' );
                var label = document.querySelector( 'label[for="fgr_2fa_code"]' );
                if ( inp.dataset.backup !== '1' ) {
                    inp.dataset.backup      = '1';
                    inp.inputMode           = 'text';
                    inp.maxLength           = 9;
                    inp.style.letterSpacing = '2px';
                    inp.placeholder         = 'XXXX-XXXX';
                    inp.value               = '';
                    label.textContent       = 'Backup-Code';
                    this.textContent        = '← Zurück zum normalen Code';
                } else {
                    inp.dataset.backup      = '0';
                    inp.inputMode           = 'numeric';
                    inp.maxLength           = 9;
                    inp.style.letterSpacing = '8px';
                    inp.placeholder         = '';
                    inp.value               = '';
                    label.textContent       = 'Sicherheitscode';
                    this.textContent        = 'Backup-Code verwenden';
                }
                inp.focus();
            } );
        } )();
        </script>
        <?php
        login_footer();
        exit;
    }

    // =========================================================
    // Kleines Login-Fenster (abgelaufene Sitzung im Backend)
    // =========================================================

    private static function is_interim(): bool {
        return isset( $_REQUEST['interim-login'] );
    }

    /**
     * Erfolgsseite wie in wp-login.php: Die Klasse "interim-login-success" am body
     * ist das Signal für wp-auth-check.js, das Fenster zu schließen.
     */
    private function render_interim_success(): void {
        global $interim_login;
        $interim_login = 'success';

        nocache_headers();
        login_header( '', '<p class="message">' . __( 'You have logged in successfully.' ) . '</p>' );
        ?>
        </div>
        <?php
        /** This action is documented in wp-login.php */
        do_action( 'login_footer' );
        ?>
        </body></html>
        <?php
        exit;
    }

    // =========================================================
    // 2FA-Einrichtung erzwingen
    // =========================================================

    public function enforce_setup(): void {
        if ( ! is_user_logged_in() || wp_doing_ajax() ) return;

        global $pagenow;
        if ( in_array( $pagenow, [ 'profile.php', 'user-edit.php' ], true ) ) return;

        $user = wp_get_current_user();
        if ( self::requires_2fa( $user ) && ! FGR_2FA_Auth::is_enabled( $user->ID ) ) {
            wp_safe_redirect( get_edit_profile_url( $user->ID ) . '#fgr-2fa-setup' );
            exit;
        }
    }

    // =========================================================
    // Hilfsmethode: Braucht diese Rolle 2FA?
    // =========================================================

    public static function requires_2fa( WP_User $user ): bool {
        $opt            = fgr_2fa_get_option();
        $required_roles = $opt['required_roles'] ?? [ 'administrator' ];
        return ! empty( array_intersect( $user->roles, $required_roles ) );
    }
}
