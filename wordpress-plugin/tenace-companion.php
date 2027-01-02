<?php
/**
 * Plugin Name: TENACE Companion API
 * Description: Secure REST API for TENACE member accounts, family posts, likes, comments and shared monthly game scores.
 * Version: 1.3.1
 * Author: TENACE
 */
if (!defined('ABSPATH')) exit;

final class TENACE_Companion_API {
    const NS = 'tenace/v1';
    const TOKEN_TTL = 604800;

    public static function init() {
        add_action('rest_api_init', [__CLASS__, 'routes']);
        add_action('init', [__CLASS__, 'register_post_type']);
        add_action('admin_menu', [__CLASS__, 'security_menu']);
        add_action('validate_password_reset', [__CLASS__, 'validate_reset_password'], 10, 2);
        register_activation_hook(__FILE__, [__CLASS__, 'activate']);
    }

    public static function activate() {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $charset = $wpdb->get_charset_collate();
        $likes = $wpdb->prefix . 'tenace_likes';
        $scores = $wpdb->prefix . 'tenace_scores';
        dbDelta("CREATE TABLE $likes (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            post_id BIGINT UNSIGNED NOT NULL,
            user_id BIGINT UNSIGNED NOT NULL,
            created_at DATETIME NOT NULL,
            PRIMARY KEY  (id),
            UNIQUE KEY post_user (post_id,user_id),
            KEY post_id (post_id)
        ) $charset;");
        dbDelta("CREATE TABLE $scores (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            user_id BIGINT UNSIGNED NOT NULL,
            game VARCHAR(40) NOT NULL,
            score INT NOT NULL DEFAULT 0,
            period CHAR(7) NOT NULL,
            created_at DATETIME NOT NULL,
            PRIMARY KEY  (id),
            KEY game_period (game,period),
            KEY user_game_period (user_id,game,period)
        ) $charset;");
        add_role('tenace_member', 'TENACE Member', ['read' => true]);
        flush_rewrite_rules();
    }

    public static function register_post_type() {
        register_post_type('tenace_post', [
            'labels' => ['name' => 'TENACE Family Posts', 'singular_name' => 'Family Post'],
            'public' => false, 'show_ui' => true, 'show_in_rest' => false,
            'supports' => ['editor', 'author'], 'capability_type' => 'post',
            'map_meta_cap' => true, 'menu_icon' => 'dashicons-groups'
        ]);
    }

    public static function routes() {
        $open = ['permission_callback' => '__return_true'];
        $auth = ['permission_callback' => [__CLASS__, 'require_auth']];
        register_rest_route(self::NS, '/security-config', ['methods'=>'GET','callback'=>[__CLASS__,'security_config'],'permission_callback'=>'__return_true']);
        register_rest_route(self::NS, '/register', ['methods'=>'POST','callback'=>[__CLASS__,'register']] + $open);
        register_rest_route(self::NS, '/login', ['methods'=>'POST','callback'=>[__CLASS__,'login']] + $open);
        register_rest_route(self::NS, '/forgot-password', ['methods'=>'POST','callback'=>[__CLASS__,'forgot_password']] + $open);
        register_rest_route(self::NS, '/me', ['methods'=>'GET','callback'=>[__CLASS__,'me']] + $auth);
        register_rest_route(self::NS, '/profile', ['methods'=>'POST','callback'=>[__CLASS__,'profile_update']] + $auth);
        register_rest_route(self::NS, '/avatar', ['methods'=>'POST','callback'=>[__CLASS__,'avatar_upload']] + $auth);
        register_rest_route(self::NS, '/members', ['methods'=>'GET','callback'=>[__CLASS__,'members'],'permission_callback'=>[__CLASS__,'require_admin']]);
        register_rest_route(self::NS, '/feed', ['methods'=>'GET','callback'=>[__CLASS__,'feed']] + $auth);
        register_rest_route(self::NS, '/feed/read', ['methods'=>'POST','callback'=>[__CLASS__,'mark_feed_read']] + $auth);
        register_rest_route(self::NS, '/posts', ['methods'=>'POST','callback'=>[__CLASS__,'create_post']] + $auth);
        register_rest_route(self::NS, '/posts/(?P<id>\d+)', ['methods'=>['POST','DELETE'],'callback'=>[__CLASS__,'mutate_post']] + $auth);
        register_rest_route(self::NS, '/posts/(?P<id>\d+)/like', ['methods'=>'POST','callback'=>[__CLASS__,'toggle_like']] + $auth);
        register_rest_route(self::NS, '/posts/(?P<id>\d+)/comments', ['methods'=>['GET','POST'],'callback'=>[__CLASS__,'comments']] + $auth);
        register_rest_route(self::NS, '/comments/(?P<id>\d+)', ['methods'=>'DELETE','callback'=>[__CLASS__,'delete_comment']] + $auth);
        register_rest_route(self::NS, '/leaderboard/(?P<game>[a-z0-9_-]+)', ['methods'=>'GET','callback'=>[__CLASS__,'leaderboard']] + $auth);
        register_rest_route(self::NS, '/scores', ['methods'=>'POST','callback'=>[__CLASS__,'submit_score']] + $auth);
        register_rest_route(self::NS, '/stats', ['methods'=>'GET','callback'=>[__CLASS__,'stats']] + $auth);
        register_rest_route(self::NS, '/admin/data', ['methods'=>'GET','callback'=>[__CLASS__,'admin_data'],'permission_callback'=>[__CLASS__,'require_admin']]);
        register_rest_route(self::NS, '/admin/action', ['methods'=>'POST','callback'=>[__CLASS__,'admin_action'],'permission_callback'=>[__CLASS__,'require_admin']]);
    }

    private static function b64($s) { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }
    private static function token($uid) {
        $payload = self::b64(wp_json_encode(['uid'=>(int)$uid, 'exp'=>time()+self::TOKEN_TTL]));
        return $payload.'.'.self::b64(hash_hmac('sha256', $payload, wp_salt('auth'), true));
    }
    private static function decode_token($token) {
        $parts = explode('.', (string)$token);
        if (count($parts)!==2) return 0;
        $expected = self::b64(hash_hmac('sha256', $parts[0], wp_salt('auth'), true));
        if (!hash_equals($expected, $parts[1])) return 0;
        $raw = base64_decode(strtr($parts[0], '-_', '+/'));
        $data = json_decode($raw, true);
        if (!$data || empty($data['uid']) || empty($data['exp']) || (int)$data['exp'] < time()) return 0;
        return (int)$data['uid'];
    }
    public static function require_auth($request) {
        $header = $request->get_header('authorization');
        if (!$header || stripos($header, 'Bearer ') !== 0) return new WP_Error('tenace_auth','Please sign in.',['status'=>401]);
        $uid = self::decode_token(substr($header,7));
        if (!$uid || !get_user_by('id',$uid)) return new WP_Error('tenace_auth','Session expired. Please sign in again.',['status'=>401]);
        wp_set_current_user($uid);
        return true;
    }
    private static function uid() { return get_current_user_id(); }
    private static function user_data($user) {
        if (!$user) return null;
        $uid = $user->ID;
        return [
            'id'=>(int)$uid,
            'first_name'=>(string)get_user_meta($uid,'first_name',true),
            'last_name'=>(string)get_user_meta($uid,'last_name',true),
            'display_name'=>(string)$user->display_name,
            'mobile'=>(string)get_user_meta($uid,'tenace_mobile',true),
            'bio'=>(string)get_user_meta($uid,'description',true),
            'avatar'=>(get_user_meta($uid,'tenace_avatar_id',true) ? wp_get_attachment_image_url((int)get_user_meta($uid,'tenace_avatar_id',true),'thumbnail') : get_avatar_url($uid,['size'=>256])),
            'role'=>user_can($uid,'manage_options')?'admin':'member'
        ];
    }
    private static function mobile($value) { return preg_replace('/[^0-9+]/','',(string)$value); }

    private static function valid_password($pass) {
        return strlen($pass)>=8 && preg_match('/[a-z]/',$pass) && preg_match('/[A-Z]/',$pass) && preg_match('/[0-9]/',$pass);
    }
    public static function validate_reset_password($errors, $user) {
        $pass=(string)($_POST['pass1']??'');
        if ($pass!=='' && !self::valid_password($pass)) $errors->add('tenace_password_policy','رمز باید حداقل ۸ کاراکتر و شامل حرف کوچک انگلیسی، حرف بزرگ انگلیسی و عدد باشد.');
    }
    public static function security_config() {
        return ['turnstile_site_key'=>(string)get_option('tenace_turnstile_site_key',''),'turnstile_enabled'=>(bool)get_option('tenace_turnstile_site_key','') && (bool)get_option('tenace_turnstile_secret_key','')];
    }
    private static function verify_turnstile($r) {
        $secret=(string)get_option('tenace_turnstile_secret_key','');
        if (!$secret) return true; // Turnstile is optional until Cloudflare is accessible.
        $response=sanitize_text_field((string)$r->get_param('cf_turnstile_response'));
        if (!$response) return new WP_Error('tenace_captcha','لطفاً تأیید کنید ربات نیستید.',['status'=>400]);
        $ip=isset($_SERVER['REMOTE_ADDR'])?sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])):'';
        $check=wp_remote_post('https://challenges.cloudflare.com/turnstile/v0/siteverify',['timeout'=>12,'body'=>['secret'=>$secret,'response'=>$response,'remoteip'=>$ip]]);
        if (is_wp_error($check)) return new WP_Error('tenace_captcha_unavailable','اعتبارسنجی امنیتی موقتاً در دسترس نیست. دوباره تلاش کنید.',['status'=>503]);
        $data=json_decode(wp_remote_retrieve_body($check),true);
        return !empty($data['success']) ? true : new WP_Error('tenace_captcha_failed','تأیید امنیتی ناموفق بود. دوباره امتحان کنید.',['status'=>403]);
    }
    public static function security_menu() { add_options_page('امنیت TENACE','امنیت TENACE','manage_options','tenace-security',[__CLASS__,'security_settings_page']); }
    public static function security_settings_page() {
        if (!current_user_can('manage_options')) return;
        if (isset($_POST['tenace_security_save']) && check_admin_referer('tenace_security_save')) {
            update_option('tenace_turnstile_site_key',sanitize_text_field(wp_unslash($_POST['site_key']??'')),false);
            update_option('tenace_turnstile_secret_key',sanitize_text_field(wp_unslash($_POST['secret_key']??'')),false);
            echo '<div class="notice notice-success"><p>تنظیمات امنیتی ذخیره شد.</p></div>';
        }
        echo '<div class="wrap"><h1>امنیت TENACE</h1><p>Turnstile فعلاً اختیاری است. تا وقتی کلیدها ثبت نشده‌اند، ثبت‌نام و بازیابی رمز بدون آن ادامه پیدا می‌کنند.</p><form method="post">';
        wp_nonce_field('tenace_security_save');
        echo '<table class="form-table"><tr><th><label for="site_key">Site Key</label></th><td><input class="regular-text" id="site_key" name="site_key" value="'.esc_attr(get_option('tenace_turnstile_site_key','')).'"></td></tr><tr><th><label for="secret_key">Secret Key</label></th><td><input class="regular-text" type="password" autocomplete="new-password" id="secret_key" name="secret_key" value="'.esc_attr(get_option('tenace_turnstile_secret_key','')).'"></td></tr></table><p><button class="button button-primary" name="tenace_security_save" value="1">ذخیره تنظیمات</button></p></form></div>';
    }

    public static function register($r) {
        $first=sanitize_text_field($r->get_param('first_name'));
        $last=sanitize_text_field($r->get_param('last_name'));
        $mobile=self::mobile($r->get_param('mobile'));
        $pass=(string)$r->get_param('password');
        $dob=sanitize_text_field((string)$r->get_param('date_of_birth'));
        if (!$first || !$last || strlen($mobile)<8 || !self::valid_password($pass) || !preg_match('/^\\d{4}-\\d{2}-\\d{2}$/',$dob) || !wp_checkdate((int)substr($dob,5,2),(int)substr($dob,8,2),(int)substr($dob,0,4),$dob))
            return new WP_Error('tenace_invalid','نام، نام خانوادگی، شماره، تاریخ تولد معتبر و رمز شامل حروف کوچک و بزرگ انگلیسی و عدد با حداقل ۸ کاراکتر لازم است.',['status'=>400]);
        $captcha=self::verify_turnstile($r); if (is_wp_error($captcha)) return $captcha;
        if (get_users(['meta_key'=>'tenace_mobile','meta_value'=>$mobile,'number'=>1]))
            return new WP_Error('tenace_exists','این شماره قبلاً ثبت شده است.',['status'=>409]);
        $email=sanitize_email($r->get_param('email'));
        if (!$email) $email='member+'.preg_replace('/\D/','',$mobile).'@members.tenace.invalid';
        if (email_exists($email)) return new WP_Error('tenace_email','این ایمیل قبلاً استفاده شده است.',['status'=>409]);
        $username='tenace_'.wp_generate_password(14,false,false);
        $uid=wp_insert_user(['user_login'=>$username,'user_pass'=>$pass,'user_email'=>$email,'first_name'=>$first,'last_name'=>$last,'display_name'=>$first.' '.$last,'role'=>'tenace_member']);
        if (is_wp_error($uid)) return $uid;
        update_user_meta($uid,'tenace_mobile',$mobile);
        update_user_meta($uid,'tenace_date_of_birth',$dob);
        return new WP_REST_Response(['token'=>self::token($uid),'user'=>self::user_data(get_user_by('id',$uid))],201);
    }
    public static function login($r) {
        $ip=isset($_SERVER['REMOTE_ADDR'])?sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])):'unknown';
        $rate_key='tenace_login_'.hash('sha256',$ip); $attempts=(int)get_transient($rate_key);
        if ($attempts>=12) return new WP_Error('tenace_login_limited','تلاش‌های ورود بیش از حد بوده است. کمی بعد دوباره تلاش کنید.',['status'=>429]);
        $mobile=self::mobile($r->get_param('mobile'));
        $users=get_users(['meta_key'=>'tenace_mobile','meta_value'=>$mobile,'number'=>1]);
        if (!$users) {set_transient($rate_key,$attempts+1,15*MINUTE_IN_SECONDS);return new WP_Error('tenace_login','شماره یا رمز عبور اشتباه است.',['status'=>401]);}
        $user=wp_authenticate($users[0]->user_login,(string)$r->get_param('password'));
        if (is_wp_error($user)) {set_transient($rate_key,$attempts+1,15*MINUTE_IN_SECONDS);return new WP_Error('tenace_login','شماره یا رمز عبور اشتباه است.',['status'=>401]);}
        delete_transient($rate_key);
        return ['token'=>self::token($user->ID),'user'=>self::user_data($user)];
    }
    public static function forgot_password($r) {
        $captcha=self::verify_turnstile($r); if (is_wp_error($captcha)) return $captcha;
        $email = sanitize_email($r->get_param('email'));
        if (!$email || !is_email($email)) {
            return new WP_Error('tenace_invalid_email', 'لطفاً ایمیل معتبر وارد کنید.', ['status'=>400]);
        }

        // Basic rate limit per IP to reduce abuse.
        $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : 'unknown';
        $rate_key = 'tenace_pwreset_' . hash('sha256', $ip);
        $attempts = (int) get_transient($rate_key);
        if ($attempts >= 5) {
            return new WP_Error('tenace_reset_limited', 'تعداد درخواست‌ها زیاد است. کمی بعد دوباره تلاش کنید.', ['status'=>429]);
        }
        set_transient($rate_key, $attempts + 1, HOUR_IN_SECONDS);

        // Always return the same public response so account existence is not disclosed.
        $user = get_user_by('email', $email);
        if ($user && !is_wp_error($user) && substr(strtolower($user->user_email), -8) !== '.invalid') {
            $key = get_password_reset_key($user);
            if (!is_wp_error($key)) {
                $reset_url = network_site_url(
                    'wp-login.php?action=rp&key=' . rawurlencode($key) . '&login=' . rawurlencode($user->user_login),
                    'login'
                );
                $subject = 'بازیابی رمز عبور حساب TENACE';
                $message = "سلام " . ($user->first_name ?: $user->display_name) . "،\n\n";
                $message .= "برای تعیین رمز عبور جدید حساب TENACE، روی لینک زیر بزنید:\n";
                $message .= $reset_url . "\n\n";
                $message .= "اگر این درخواست از طرف شما نبوده، این ایمیل را نادیده بگیرید.\n";
                $message .= "خانواده موسیقایی TENACE";
                wp_mail($user->user_email, $subject, $message);
            }
        }

        return [
            'sent' => true,
            'message' => 'اگر این ایمیل به یک حساب معتبر TENACE متصل باشد، لینک بازیابی رمز عبور برای آن ارسال می‌شود.'
        ];
    }

    public static function me() { return self::user_data(wp_get_current_user()); }
    public static function profile_update($r) {
        $uid=self::uid(); $data=[];
        foreach (['first_name','last_name'] as $k) if ($r->get_param($k)!==null) $data[$k]=sanitize_text_field($r->get_param($k));
        if ($data) { $data['ID']=$uid; $res=wp_update_user($data); if (is_wp_error($res)) return $res; }
        if ($r->get_param('bio')!==null) update_user_meta($uid,'description',sanitize_textarea_field($r->get_param('bio')));
        return self::user_data(get_user_by('id',$uid));
    }
    public static function avatar_upload($r) {
        $files=$r->get_file_params();
        if (empty($files['file']) || !empty($files['file']['error'])) return new WP_Error('tenace_avatar','فایل تصویر دریافت نشد.',['status'=>400]);
        $file=$files['file'];
        if (!empty($file['size']) && $file['size']>5*1024*1024) return new WP_Error('tenace_avatar_size','حجم تصویر باید کمتر از ۵ مگابایت باشد.',['status'=>400]);
        $type=wp_check_filetype_and_ext($file['tmp_name'],$file['name']);
        if (empty($type['type']) || strpos($type['type'],'image/')!==0) return new WP_Error('tenace_avatar_type','فقط فایل تصویری مجاز است.',['status'=>400]);
        require_once ABSPATH.'wp-admin/includes/file.php';
        require_once ABSPATH.'wp-admin/includes/media.php';
        require_once ABSPATH.'wp-admin/includes/image.php';
        $_FILES['tenace_avatar_upload']=$file;
        $attachment=media_handle_upload('tenace_avatar_upload',0);
        if (is_wp_error($attachment)) return $attachment;
        update_user_meta(self::uid(),'tenace_avatar_id',(int)$attachment);
        return ['avatar'=>wp_get_attachment_image_url((int)$attachment,'thumbnail')];
    }

    public static function members($r) {
        $page=max(1,(int)$r->get_param('page'));
        $q=new WP_User_Query(['role__in'=>['tenace_member','administrator'],'number'=>30,'paged'=>$page,'orderby'=>'registered','order'=>'DESC']);
        return ['members'=>array_map([__CLASS__,'user_data'],$q->get_results()),'total'=>(int)$q->get_total()];
    }
    private static function family_unread_count($uid,$after) {
        $args=['post_type'=>'tenace_post','post_status'=>'publish','posts_per_page'=>1,'fields'=>'ids','author__not_in'=>[(int)$uid],'date_query'=>[['after'=>$after,'inclusive'=>false]],'no_found_rows'=>false];
        $q=new WP_Query($args);
        return (int)$q->found_posts;
    }
    public static function feed($r) {
        $uid=self::uid();
        $last=(string)get_user_meta($uid,'tenace_family_last_read',true);
        if (!$last) {
            $last=current_time('mysql');
            update_user_meta($uid,'tenace_family_last_read',$last);
        }
        $page=max(1,(int)$r->get_param('page'));
        $q=new WP_Query(['post_type'=>'tenace_post','post_status'=>'publish','posts_per_page'=>20,'paged'=>$page,'orderby'=>'date','order'=>'DESC']);
        $items=[];
        foreach($q->posts as $p) {
            $author=(int)$p->post_author;
            $items[]=['id'=>(int)$p->ID,'content'=>wp_strip_all_tags($p->post_content),'date'=>get_post_time('c',true,$p),'author'=>self::user_data(get_user_by('id',$author)),'likes'=>self::like_count($p->ID),'liked'=>self::liked($p->ID,$uid),'comments'=>get_comments_number($p->ID),'can_edit'=>($author===$uid || current_user_can('manage_options'))];
        }
        return ['posts'=>$items,'pages'=>(int)$q->max_num_pages,'unread_count'=>self::family_unread_count($uid,$last)];
    }
    public static function mark_feed_read($r) {
        update_user_meta(self::uid(),'tenace_family_last_read',current_time('mysql',true));
        return ['unread_count'=>0];
    }
    private static function notify_family_post($post_id) {
        if (!class_exists('TENACE_Notifications') || !method_exists('TENACE_Notifications','push')) return;
        $post=get_post($post_id);
        if (!$post) return;
        $users=get_users(['role'=>'tenace_member','number'=>-1,'fields'=>['ID']]);
        foreach($users as $user) {
            $uid=(int)$user->ID;
            if ($uid===(int)$post->post_author) continue;
            $last=(string)get_user_meta($uid,'tenace_family_last_read',true);
            if (!$last) $last='1970-01-01 00:00:00';
            $count=self::family_unread_count($uid,$last);
            if ($count<1) continue;
            TENACE_Notifications::push('خبر تازه در خانوادهٔ تناچه','یک نوشتهٔ تازه در فید خانواده منتشر شده است.','family',$uid,$count);
        }
    }
    public static function create_post($r) {
        $content=trim((string)$r->get_param('content'));
        if (!$content || mb_strlen($content)>5000) return new WP_Error('tenace_post','متن نوشته معتبر نیست.',['status'=>400]);
        $id=wp_insert_post(['post_type'=>'tenace_post','post_status'=>'publish','post_author'=>self::uid(),'post_content'=>sanitize_textarea_field($content)],true);
        if (is_wp_error($id)) return $id;
        self::notify_family_post((int)$id);
        return new WP_REST_Response(['id'=>(int)$id],201);
    }
    public static function mutate_post($r) {
        $id=(int)$r['id'];
        $post=get_post($id);
        if (!$post || $post->post_type!=='tenace_post' || $post->post_status!=='publish')
            return new WP_Error('not_found','نوشته پیدا نشد.',['status'=>404]);
        if ((int)$post->post_author!==self::uid() && !current_user_can('manage_options'))
            return new WP_Error('forbidden','فقط نویسنده یا مدیر می‌تواند این نوشته را تغییر دهد.',['status'=>403]);
        if ($r->get_method()==='DELETE') {
            $deleted=wp_delete_post($id,true);
            if (!$deleted) return new WP_Error('delete_failed','حذف نوشته انجام نشد.',['status'=>500]);
            return ['deleted'=>true,'id'=>$id];
        }
        $content=trim((string)$r->get_param('content'));
        if (!$content || mb_strlen($content)>5000)
            return new WP_Error('tenace_post','متن نوشته معتبر نیست.',['status'=>400]);
        $updated=wp_update_post(['ID'=>$id,'post_content'=>sanitize_textarea_field($content)],true);
        if (is_wp_error($updated)) return $updated;
        return ['updated'=>true,'id'=>$id,'content'=>wp_strip_all_tags($content)];
    }
    private static function like_count($post) { global $wpdb; return (int)$wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}tenace_likes WHERE post_id=%d",$post)); }
    private static function liked($post,$uid) { global $wpdb; return (bool)$wpdb->get_var($wpdb->prepare("SELECT id FROM {$wpdb->prefix}tenace_likes WHERE post_id=%d AND user_id=%d",$post,$uid)); }
    public static function toggle_like($r) {
        global $wpdb; $post=(int)$r['id']; $uid=self::uid();
        if (get_post_type($post)!=='tenace_post') return new WP_Error('not_found','نوشته پیدا نشد.',['status'=>404]);
        if (self::liked($post,$uid)) $wpdb->delete($wpdb->prefix.'tenace_likes',['post_id'=>$post,'user_id'=>$uid],['%d','%d']);
        else $wpdb->insert($wpdb->prefix.'tenace_likes',['post_id'=>$post,'user_id'=>$uid,'created_at'=>current_time('mysql')],['%d','%d','%s']);
        return ['liked'=>self::liked($post,$uid),'likes'=>self::like_count($post)];
    }
    public static function comments($r) {
        $post=(int)$r['id'];
        if (get_post_type($post)!=='tenace_post') return new WP_Error('not_found','نوشته پیدا نشد.',['status'=>404]);
        if ($r->get_method()==='POST') {
            $content=trim((string)$r->get_param('content'));
            if (!$content || mb_strlen($content)>2000) return new WP_Error('tenace_comment','متن دیدگاه معتبر نیست.',['status'=>400]);
            $cid=wp_insert_comment(['comment_post_ID'=>$post,'comment_content'=>sanitize_textarea_field($content),'user_id'=>self::uid(),'comment_approved'=>1]);
            if (!$cid) return new WP_Error('tenace_comment','ثبت دیدگاه انجام نشد.',['status'=>500]);
        }
        $comments=get_comments(['post_id'=>$post,'status'=>'approve','orderby'=>'comment_date_gmt','order'=>'ASC']);
        return ['comments'=>array_map(function($c){return ['id'=>(int)$c->comment_ID,'content'=>wp_strip_all_tags($c->comment_content),'date'=>$c->comment_date_gmt,'author'=>self::user_data(get_user_by('id',$c->user_id)),'can_delete'=>((int)$c->user_id===self::uid()||current_user_can('moderate_comments'))];},$comments)];
    }
    public static function delete_comment($r) {
        $c=get_comment((int)$r['id']);
        if (!$c) return new WP_Error('not_found','دیدگاه پیدا نشد.',['status'=>404]);
        if ((int)$c->user_id!==self::uid() && !current_user_can('moderate_comments')) return new WP_Error('forbidden','اجازهٔ حذف این دیدگاه را نداری.',['status'=>403]);
        wp_delete_comment($c->comment_ID,true);
        return ['deleted'=>true];
    }
    public static function submit_score($r) {
        global $wpdb;
        $game=sanitize_key($r->get_param('game'));
        $score=(int)$r->get_param('score');
        if (!in_array($game,['notes','composer','instrument','quiz','rhythm','detective','goldenEar','scoreCipher','orchestraMaster'],true) || $score<0 || $score>100000) return new WP_Error('tenace_score','امتیاز معتبر نیست.',['status'=>400]);
        $period=wp_date('Y-m');
        $wpdb->insert($wpdb->prefix.'tenace_scores',['user_id'=>self::uid(),'game'=>$game,'score'=>$score,'period'=>$period,'created_at'=>current_time('mysql')],['%d','%s','%d','%s','%s']);
        return ['saved'=>true,'period'=>$period];
    }
    public static function leaderboard($r) {
        global $wpdb;
        $game=sanitize_key($r['game']); $period=sanitize_text_field($r->get_param('period'));
        if (!preg_match('/^\d{4}-\d{2}$/',$period)) $period=wp_date('Y-m');
        $rows=$wpdb->get_results($wpdb->prepare("SELECT user_id, MAX(score) AS score FROM {$wpdb->prefix}tenace_scores WHERE game=%s AND period=%s GROUP BY user_id ORDER BY score DESC LIMIT 50",$game,$period));
        $out=[]; $rank=1;
        foreach($rows as $row){$u=get_user_by('id',(int)$row->user_id);if($u)$out[]=['rank'=>$rank++,'score'=>(int)$row->score,'user'=>self::user_data($u)];}
        return ['game'=>$game,'period'=>$period,'leaderboard'=>$out];
    }

    public static function require_admin($request) {
        $auth=self::require_auth($request);
        if (is_wp_error($auth)) return $auth;
        if (!current_user_can('manage_options')) return new WP_Error('tenace_forbidden','دسترسی مدیر لازم است.',['status'=>403]);
        return true;
    }
    public static function admin_data($r) {
        global $wpdb;
        $users=get_users(['role__in'=>['tenace_member','administrator'],'number'=>200,'orderby'=>'registered','order'=>'DESC']);
        $posts=get_posts(['post_type'=>'tenace_post','post_status'=>['publish','draft','pending'],'numberposts'=>100,'orderby'=>'date','order'=>'DESC']);
        $settings=get_option('tenace_admin_content',[]);
        $counts=wp_count_posts('tenace_post');
        return [
            'stats'=>['members'=>count($users),'posts'=>(int)$counts->publish,'comments'=>(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->comments} WHERE comment_approved='1'")],
            'members'=>array_map([__CLASS__,'user_data'],$users),
            'posts'=>array_map(function($p){return ['id'=>(int)$p->ID,'content'=>wp_trim_words(wp_strip_all_tags($p->post_content),24),'date'=>get_post_time('c',true,$p),'author'=>get_the_author_meta('display_name',$p->post_author)];},$posts),
            'settings'=>is_array($settings)?$settings:[]
        ];
    }
    public static function admin_action($r) {
        $action=sanitize_key($r->get_param('action'));
        if ($action==='create_member') {
            $first=sanitize_text_field($r->get_param('first_name')); $last=sanitize_text_field($r->get_param('last_name'));
            $mobile=self::mobile($r->get_param('mobile')); $password=(string)$r->get_param('password');
            if (!$first||!$last||strlen($mobile)<8||!self::valid_password($password)) return new WP_Error('tenace_invalid','رمز باید حداقل ۸ کاراکتر و شامل حرف کوچک، حرف بزرگ و عدد باشد.',['status'=>400]);
            if (get_users(['meta_key'=>'tenace_mobile','meta_value'=>$mobile,'number'=>1])) return new WP_Error('tenace_exists','این شماره قبلاً ثبت شده است.',['status'=>409]);
            $email='member+'.preg_replace('/\D/','',$mobile).'@members.tenace.invalid';
            $uid=wp_insert_user(['user_login'=>'tenace_'.wp_generate_password(14,false,false),'user_pass'=>$password,'user_email'=>$email,'first_name'=>$first,'last_name'=>$last,'display_name'=>$first.' '.$last,'role'=>'tenace_member']);
            if (is_wp_error($uid)) return $uid; update_user_meta($uid,'tenace_mobile',$mobile);
            return ['created'=>true,'member'=>self::user_data(get_user_by('id',$uid))];
        }
        if ($action==='update_member') {
            $uid=(int)$r->get_param('id'); $u=get_user_by('id',$uid);
            if (!$u || !in_array('tenace_member',(array)$u->roles,true)) return new WP_Error('not_found','عضو پیدا نشد.',['status'=>404]);
            $first=sanitize_text_field($r->get_param('first_name')); $last=sanitize_text_field($r->get_param('last_name'));
            $updated=wp_update_user(['ID'=>$uid,'first_name'=>$first,'last_name'=>$last,'display_name'=>trim($first.' '.$last)]);
            if (is_wp_error($updated)) return $updated;
            if ($r->get_param('bio')!==null) update_user_meta($uid,'description',sanitize_textarea_field($r->get_param('bio')));
            return ['updated'=>true,'member'=>self::user_data(get_user_by('id',$uid))];
        }
        if ($action==='delete_member') {
            $uid=(int)$r->get_param('id'); $u=get_user_by('id',$uid);
            if (!$u || !in_array('tenace_member',(array)$u->roles,true)) return new WP_Error('not_found','عضو قابل حذف پیدا نشد.',['status'=>404]);
            require_once ABSPATH.'wp-admin/includes/user.php'; wp_delete_user($uid,get_current_user_id()); return ['deleted'=>true];
        }
        if ($action==='delete_post') {
            $id=(int)$r->get_param('id'); if (get_post_type($id)!=='tenace_post') return new WP_Error('not_found','نوشته پیدا نشد.',['status'=>404]);
            wp_delete_post($id,true); return ['deleted'=>true];
        }
        if ($action==='save_settings') {
            $key=sanitize_key($r->get_param('key')); $allowed=['events','memories','artists','composer_questions'];
            if (!in_array($key,$allowed,true)) return new WP_Error('invalid_key','بخش درخواستی مجاز نیست.',['status'=>400]);
            $value=$r->get_param('value'); if (!is_array($value)) return new WP_Error('invalid_value','داده باید آرایه‌ای معتبر باشد.',['status'=>400]);
            $all=get_option('tenace_admin_content',[]); if (!is_array($all)) $all=[]; $all[$key]=$value; update_option('tenace_admin_content',$all,false);
            return ['saved'=>true,'key'=>$key];
        }
        return new WP_Error('invalid_action','عملیات شناخته نشد.',['status'=>400]);
    }

    public static function stats() {
        $q=new WP_User_Query(['role__in'=>['tenace_member','administrator'],'fields'=>'ID','number'=>1]);
        return ['member_count'=>(int)$q->get_total()];
    }
}
TENACE_Companion_API::init();