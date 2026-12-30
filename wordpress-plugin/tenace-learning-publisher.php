<?php
/**
 * Plugin Name: TENACE Learning Publisher
 * Description: Admin publishing API for TENACE app content with selectable app destinations.
 * Version: 1.0.0
 * Author: TENACE
 */
if (!defined('ABSPATH')) exit;

final class TENACE_Learning_Publisher {
    const NS = 'tenace/v1';
    const TYPE = 'tenace_learning';
    const PLACEMENTS = ['learning','family','memories','home'];

    public static function init() {
        add_action('init', [__CLASS__, 'register_type']);
        add_action('rest_api_init', [__CLASS__, 'routes']);
    }

    public static function register_type() {
        register_post_type(self::TYPE, [
            'labels' => ['name' => 'TENACE App Articles', 'singular_name' => 'TENACE App Article'],
            'public' => false, 'show_ui' => true, 'show_in_rest' => false,
            'supports' => ['title','editor','author','thumbnail'],
            'capability_type' => 'post', 'map_meta_cap' => true,
            'menu_icon' => 'dashicons-welcome-write-blog'
        ]);
    }

    private static function b64($value) {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private static function token_uid($token) {
        $parts = explode('.', (string)$token);
        if (count($parts) !== 2) return 0;
        $expected = self::b64(hash_hmac('sha256', $parts[0], wp_salt('auth'), true));
        if (!hash_equals($expected, $parts[1])) return 0;
        $raw = base64_decode(strtr($parts[0], '-_', '+/'));
        $data = json_decode($raw, true);
        if (!$data || empty($data['uid']) || empty($data['exp']) || (int)$data['exp'] < time()) return 0;
        return (int)$data['uid'];
    }

    public static function require_auth($request) {
        $header = $request->get_header('authorization');
        if (!$header || stripos($header, 'Bearer ') !== 0) {
            return new WP_Error('tenace_auth', 'Please sign in.', ['status' => 401]);
        }
        $uid = self::token_uid(substr($header, 7));
        if (!$uid || !get_user_by('id', $uid)) {
            return new WP_Error('tenace_auth', 'Session expired. Please sign in again.', ['status' => 401]);
        }
        wp_set_current_user($uid);
        return true;
    }

    public static function require_admin($request) {
        $auth = self::require_auth($request);
        if (is_wp_error($auth)) return $auth;
        if (!current_user_can('manage_options')) {
            return new WP_Error('tenace_forbidden', 'دسترسی مدیر لازم است.', ['status' => 403]);
        }
        return true;
    }

    public static function routes() {
        register_rest_route(self::NS, '/learning-posts', [
            [
                'methods' => WP_REST_Server::READABLE,
                'callback' => [__CLASS__, 'list_posts'],
                'permission_callback' => [__CLASS__, 'require_auth']
            ],
            [
                'methods' => WP_REST_Server::CREATABLE,
                'callback' => [__CLASS__, 'create_post'],
                'permission_callback' => [__CLASS__, 'require_admin']
            ]
        ]);
        register_rest_route(self::NS, '/learning-posts/(?P<id>\\d+)', [
            [
                'methods' => 'POST',
                'callback' => [__CLASS__, 'update_post'],
                'permission_callback' => [__CLASS__, 'require_admin']
            ],
            [
                'methods' => 'DELETE',
                'callback' => [__CLASS__, 'delete_post'],
                'permission_callback' => [__CLASS__, 'require_admin']
            ]
        ]);
        register_rest_route(self::NS, '/learning-media', [
            'methods' => WP_REST_Server::CREATABLE,
            'callback' => [__CLASS__, 'upload_media'],
            'permission_callback' => [__CLASS__, 'require_admin']
        ]);
    }

    private static function normalize_placements($value) {
        if (!is_array($value)) $value = ['learning'];
        $value = array_values(array_unique(array_filter(array_map('sanitize_key', $value))));
        $value = array_values(array_intersect($value, self::PLACEMENTS));
        return $value ?: ['learning'];
    }

    private static function serialize_post($post) {
        $placements = get_post_meta($post->ID, '_tenace_app_placements', true);
        if (!is_array($placements) || !$placements) $placements = ['learning'];
        return [
            'id' => (int)$post->ID,
            'title' => get_the_title($post),
            'content' => apply_filters('the_content', $post->post_content),
            'date' => get_post_time('c', true, $post),
            'author' => get_the_author_meta('display_name', $post->post_author),
            'placements' => array_values(array_intersect($placements, self::PLACEMENTS)),
            'image' => get_the_post_thumbnail_url($post->ID, 'large') ?: '',
            'status' => $post->post_status
        ];
    }

    public static function list_posts($request) {
        $all = $request->get_param('all') === '1' || $request->get_param('all') === 1;
        if ($all && !current_user_can('manage_options')) {
            return new WP_Error('tenace_forbidden', 'دسترسی مدیر لازم است.', ['status' => 403]);
        }
        $placement = sanitize_key((string)$request->get_param('placement'));
        if (!$all && !in_array($placement, self::PLACEMENTS, true)) $placement = 'learning';

        $query = new WP_Query([
            'post_type' => self::TYPE,
            'post_status' => 'publish',
            'posts_per_page' => 100,
            'post_status' => $all ? ['publish','draft','future','pending'] : 'publish',
            'orderby' => 'date',
            'order' => 'DESC',
            'no_found_rows' => true
        ]);
        $items = [];
        foreach ($query->posts as $post) {
            $data = self::serialize_post($post);
            if ($all || in_array($placement, $data['placements'], true)) $items[] = $data;
        }
        return ['posts' => $items];
    }

    private static function save($request, $id = 0) {
        $title = sanitize_text_field((string)$request->get_param('title'));
        $content = wp_kses_post((string)$request->get_param('content'));
        if (!$title || !trim(wp_strip_all_tags($content))) {
            return new WP_Error('tenace_invalid_post', 'عنوان و متن مطلب الزامی است.', ['status' => 400]);
        }
        $placements = self::normalize_placements($request->get_param('placements'));
        $status = sanitize_key((string)$request->get_param('status'));
        if (!in_array($status, ['publish','draft','future'], true)) $status = 'publish';
        $publish_at = sanitize_text_field((string)$request->get_param('publish_at'));
        $date = '';
        if ($status === 'future') {
            $stamp = $publish_at ? strtotime($publish_at) : false;
            if (!$stamp || $stamp <= current_time('timestamp')) {
                return new WP_Error('tenace_schedule', 'برای زمان‌بندی، تاریخ و ساعت آینده انتخاب کن.', ['status' => 400]);
            }
            $date = wp_date('Y-m-d H:i:s', $stamp);
        }
        $args = [
            'post_type' => self::TYPE,
            'post_status' => $status,
            'post_title' => $title,
            'post_content' => $content,
            'post_author' => get_current_user_id()
        ];
        if ($date) $args['post_date'] = $date;
        if ($id) $args['ID'] = $id;
        $post_id = $id ? wp_update_post($args, true) : wp_insert_post($args, true);
        if (is_wp_error($post_id)) return $post_id;
        update_post_meta($post_id, '_tenace_app_placements', $placements);
        return new WP_REST_Response(self::serialize_post(get_post($post_id)), $id ? 200 : 201);
    }

    public static function create_post($request) {
        return self::save($request, 0);
    }

    public static function update_post($request) {
        $id = (int)$request['id'];
        $post = get_post($id);
        if (!$post || $post->post_type !== self::TYPE) {
            return new WP_Error('not_found', 'مطلب پیدا نشد.', ['status' => 404]);
        }
        return self::save($request, $id);
    }

    public static function delete_post($request) {
        $id = (int)$request['id'];
        $post = get_post($id);
        if (!$post || $post->post_type !== self::TYPE) {
            return new WP_Error('not_found', 'مطلب پیدا نشد.', ['status' => 404]);
        }
        wp_delete_post($id, true);
        return ['deleted' => true, 'id' => $id];
    }

    public static function upload_media($request) {
        $files = $request->get_file_params();
        if (empty($files['file']) || !empty($files['file']['error'])) {
            return new WP_Error('tenace_upload', 'فایل تصویر دریافت نشد.', ['status' => 400]);
        }
        $file = $files['file'];
        if (!empty($file['size']) && $file['size'] > 8 * 1024 * 1024) {
            return new WP_Error('tenace_upload_size', 'حجم عکس باید کمتر از ۸ مگابایت باشد.', ['status' => 400]);
        }
        $type = wp_check_filetype_and_ext($file['tmp_name'], $file['name']);
        if (empty($type['type']) || strpos($type['type'], 'image/') !== 0) {
            return new WP_Error('tenace_upload_type', 'فقط فایل تصویری مجاز است.', ['status' => 400]);
        }
        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/media.php';
        require_once ABSPATH . 'wp-admin/includes/image.php';
        $_FILES['tenace_learning_upload'] = $file;
        $attachment_id = media_handle_upload('tenace_learning_upload', 0);
        unset($_FILES['tenace_learning_upload']);
        if (is_wp_error($attachment_id)) return $attachment_id;
        return ['id' => (int)$attachment_id, 'url' => wp_get_attachment_url($attachment_id)];
    }
}
TENACE_Learning_Publisher::init();
