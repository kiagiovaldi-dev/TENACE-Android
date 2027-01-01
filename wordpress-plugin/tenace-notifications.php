<?php
/**
 * Plugin Name: TENACE Notifications
 * Description: In-app notification center and Firebase Cloud Messaging for TENACE.
 * Version: 1.0.6
 */
if (!defined('ABSPATH')) exit;
final class TENACE_Notifications {
 const NS='tenace/v1'; const TYPE='tenace_notification'; const TOKENS='tenace_push_tokens'; const OPT='tenace_fcm_service_account';
 static function init(){add_action('init',[__CLASS__,'type']);add_action('init',[__CLASS__,'ensure_birthday_schedule'],20);add_action('tenace_daily_birthdays',[__CLASS__,'send_birthday_notifications']);add_action('rest_api_init',[__CLASS__,'routes']);add_action('admin_menu',[__CLASS__,'menu']);register_activation_hook(__FILE__,[__CLASS__,'activate']);register_deactivation_hook(__FILE__,[__CLASS__,'deactivate']);}
 static function activate(){self::schedule_birthdays();}
 static function deactivate(){$t=wp_next_scheduled('tenace_daily_birthdays');if($t)wp_unschedule_event($t,'tenace_daily_birthdays');}
 static function schedule_birthdays(){if(!wp_next_scheduled('tenace_daily_birthdays')){$tz=wp_timezone();$now=new DateTimeImmutable('now',$tz);$next=$now->setTime(9,0);if($next<=$now)$next=$next->modify('+1 day');wp_schedule_event($next->getTimestamp(),'daily','tenace_daily_birthdays');}}
 static function ensure_birthday_schedule(){self::schedule_birthdays();}
 static function type(){register_post_type(self::TYPE,['labels'=>['name'=>'اعلان‌های TENACE','singular_name'=>'اعلان'],'public'=>false,'show_ui'=>true,'show_in_menu'=>true,'supports'=>['title','editor'],'menu_icon'=>'dashicons-megaphone']);}
 static function uid($token){$p=explode('.',(string)$token);if(count($p)!==2)return 0;$sig=rtrim(strtr(base64_encode(hash_hmac('sha256',$p[0],wp_salt('auth'),true)),'+/','-_'),'=');if(!hash_equals($sig,$p[1]))return 0;$d=json_decode(base64_decode(strtr($p[0],'-_','+/')),true);return $d&&!empty($d['uid'])&&!empty($d['exp'])&&(int)$d['exp']>=time()?(int)$d['uid']:0;}
 static function auth($r){$h=$r->get_header('authorization');$id=$h&&stripos($h,'Bearer ')===0?self::uid(substr($h,7)):0;if(!$id||!get_user_by('id',$id))return new WP_Error('tenace_auth','Please sign in.',['status'=>401]);wp_set_current_user($id);return true;}
 static function admin($r){$a=self::auth($r);if(is_wp_error($a))return $a;return current_user_can('manage_options')?true:new WP_Error('tenace_forbidden','دسترسی مدیریت لازم است.',['status'=>403]);}
 static function routes(){
  register_rest_route(self::NS,'/notifications',['methods'=>'GET','callback'=>[__CLASS__,'listing'],'permission_callback'=>[__CLASS__,'auth']]);
  register_rest_route(self::NS,'/notifications/(?P<id>\d+)/read',['methods'=>'POST','callback'=>[__CLASS__,'read'],'permission_callback'=>[__CLASS__,'auth']]);
  register_rest_route(self::NS,'/push-token',['methods'=>'POST','callback'=>[__CLASS__,'save_token'],'permission_callback'=>[__CLASS__,'auth']]);
  register_rest_route(self::NS,'/notifications/send',['methods'=>'POST','callback'=>[__CLASS__,'send'],'permission_callback'=>[__CLASS__,'admin']]);
 }
 static function listing(){ $uid=get_current_user_id();$q=new WP_Query(['post_type'=>self::TYPE,'post_status'=>'publish','posts_per_page'=>100,'orderby'=>'date','order'=>'DESC','meta_query'=>['relation'=>'OR',['key'=>'_tn_recipient_user','compare'=>'NOT EXISTS'],['key'=>'_tn_recipient_user','value'=>$uid,'compare'=>'=','type'=>'NUMERIC']]]);$a=[];$unread=0;foreach($q->posts as $p){$read=array_map('intval',(array)get_post_meta($p->ID,'_tn_read',true));$is=in_array($uid,$read,true);if(!$is)$unread++;$a[]=['id'=>(int)$p->ID,'title'=>get_the_title($p),'body'=>wp_strip_all_tags($p->post_content),'url'=>(string)get_post_meta($p->ID,'_tn_url',true),'created'=>get_post_time('c',true,$p),'read'=>$is];}return ['notifications'=>$a,'unread'=>$unread];}
 static function read($r){$id=(int)$r['id'];$p=get_post($id);if(!$p||$p->post_type!==self::TYPE||$p->post_status!=='publish')return new WP_Error('not_found','اعلان پیدا نشد.',['status'=>404]);$target=(int)get_post_meta($id,'_tn_recipient_user',true);if($target&&$target!==get_current_user_id())return new WP_Error('not_found','اعلان پیدا نشد.',['status'=>404]);$a=array_map('intval',(array)get_post_meta($id,'_tn_read',true));$uid=get_current_user_id();if(!in_array($uid,$a,true)){$a[]=$uid;update_post_meta($id,'_tn_read',$a);}return ['saved'=>true];}
 static function save_token($r){$t=sanitize_text_field((string)$r->get_param('token'));if(strlen($t)<30||strlen($t)>4096)return new WP_Error('bad_token','توکن دستگاه معتبر نیست.',['status'=>400]);$a=(array)get_option(self::TOKENS,[]);$a[get_current_user_id()]=['token'=>$t,'updated'=>time()];update_option(self::TOKENS,$a,false);return ['saved'=>true];}
 static function validate_service_account($raw){
  $sa=json_decode((string)$raw,true);
  if(json_last_error()!==JSON_ERROR_NONE)return new WP_Error('fcm_json','ساختار JSON معتبر نیست: '.json_last_error_msg());
  if(!is_array($sa))return new WP_Error('fcm_json','محتوای واردشده باید یک شیء JSON باشد.');
  if(($sa['type']??'')!=='service_account')return new WP_Error('fcm_type','این فایل، فایل Service Account گوگل نیست؛ مقدار type باید service_account باشد.');
  foreach(['project_id'=>'شناسه پروژه (project_id)','client_email'=>'ایمیل حساب سرویس (client_email)','private_key'=>'کلید خصوصی (private_key)'] as $field=>$label){
   if(!isset($sa[$field])||!is_string($sa[$field])||trim($sa[$field])==='')return new WP_Error('fcm_missing','فیلد ضروری خالی یا موجود نیست: '.$label);
  }
  if(!function_exists('openssl_pkey_get_private'))return new WP_Error('fcm_openssl','قابلیت OpenSSL روی هاست فعال نیست.');
  $key=openssl_pkey_get_private($sa['private_key']);
  if(!$key)return new WP_Error('fcm_key','قالب private_key قابل خواندن نیست. فایل JSON اصلی را بدون تغییر در وردپرس وارد کن.');
  return $sa;
 }
 static function access_token($sa){$now=time();$b=function($v){return rtrim(strtr(base64_encode($v),'+/','-_'),'=');};$h=$b(wp_json_encode(['alg'=>'RS256','typ'=>'JWT']));$c=$b(wp_json_encode(['iss'=>$sa['client_email'],'scope'=>'https://www.googleapis.com/auth/firebase.messaging','aud'=>'https://oauth2.googleapis.com/token','iat'=>$now,'exp'=>$now+3600]));$u=$h.'.'.$c;$key=openssl_pkey_get_private($sa['private_key']);if(!$key||!openssl_sign($u,$sig,$key,OPENSSL_ALGO_SHA256))return new WP_Error('fcm_sign','امضای کلید Firebase ناموفق بود.');$res=wp_remote_post('https://oauth2.googleapis.com/token',['timeout'=>20,'body'=>['grant_type'=>'urn:ietf:params:oauth:grant-type:jwt-bearer','assertion'=>$u.'.'.$b($sig)]]);if(is_wp_error($res))return $res;$d=json_decode(wp_remote_retrieve_body($res),true);return $d['access_token']??new WP_Error('fcm_oauth','دریافت مجوز Firebase ناموفق بود.');}
 static function clean_route($route){$route=sanitize_text_field((string)$route);$route=trim($route," /");$allowed=['home','family','games','gamePlay','memories','learning','teacher','teacherPractice','teacherReports','teacherPlan','upcoming','calendar','members','admin','notifications','profile'];return in_array($route,$allowed,true)?$route:'notifications';}
 static function push($title,$body,$url,$recipient=0,$badge_count=null){
  $sa=self::validate_service_account(get_option(self::OPT,''));
  if(is_wp_error($sa))return $sa;
  $access=self::access_token($sa);
  if(is_wp_error($access))return $access;
  $all_tokens=(array)get_option(self::TOKENS,[]);
  $tokens=$recipient?(isset($all_tokens[$recipient])?[$recipient=>$all_tokens[$recipient]]:[]):$all_tokens;
  $sent=0;$failed=0;
  $android=['priority'=>'HIGH'];
  if($badge_count!==null)$android['notification']=['notification_count'=>max(1,(int)$badge_count)];
  foreach($tokens as $uid=>$entry){
   $token=$entry['token']??'';
   if(!$token)continue;
   $res=wp_remote_post('https://fcm.googleapis.com/v1/projects/'.rawurlencode($sa['project_id']).'/messages:send',[
    'timeout'=>20,
    'headers'=>['Authorization'=>'Bearer '.$access,'Content-Type'=>'application/json'],
    'body'=>wp_json_encode(['message'=>[
     'token'=>$token,
     'notification'=>['title'=>$title,'body'=>$body],
     'data'=>['route'=>self::clean_route($url)],
     'android'=>$android
    ]])
   ]);
   $code=is_wp_error($res)?0:wp_remote_retrieve_response_code($res);
   if($code>=200&&$code<300)$sent++;
   else{$failed++;if($code===404){unset($tokens[$uid]);unset($all_tokens[$uid]);}}
  }
  update_option(self::TOKENS,$recipient?$all_tokens:$tokens,false);
  return ['sent'=>$sent,'failed'=>$failed];
 }
 static function send($r){$title=sanitize_text_field((string)$r->get_param('title'));$body=sanitize_textarea_field((string)$r->get_param('body'));$url=esc_url_raw((string)$r->get_param('url'));$recipient=absint($r->get_param('recipient_id'));if(!$title||!$body)return new WP_Error('invalid','عنوان و متن الزامی است.',['status'=>400]);if($recipient){$target=get_user_by('id',$recipient);if(!$target||!in_array('tenace_member',(array)$target->roles,true))return new WP_Error('invalid_recipient','عضو انتخاب‌شده پیدا نشد.',['status'=>400]);}$id=wp_insert_post(['post_type'=>self::TYPE,'post_status'=>'publish','post_title'=>$title,'post_content'=>$body],true);if(is_wp_error($id))return $id;update_post_meta($id,'_tn_url',$url);if($recipient)update_post_meta($id,'_tn_recipient_user',$recipient);$p=self::push($title,$body,$url,$recipient);return is_wp_error($p)?['saved'=>true,'recipient_id'=>$recipient,'push_error'=>$p->get_error_message()]:['saved'=>true,'recipient_id'=>$recipient]+$p;}
 static function send_birthday_notifications(){
  $today=wp_date('m-d');$year=wp_date('Y');$users=get_users(['role'=>'tenace_member','number'=>-1,'fields'=>['ID','display_name']]);$sent=0;$skipped=0;
  foreach($users as $user){
   $dob=(string)get_user_meta($user->ID,'tenace_date_of_birth',true);
   if(!preg_match('/^\\d{4}-(\\d{2})-(\\d{2})$/',$dob,$m)||$m[1].'-'.$m[2]!==$today){continue;}
   $marker='tenace_birthday_'.$year.'_'.$user->ID;if(!add_option($marker,'processing','',false)){$skipped++;continue;}
   $first=(string)get_user_meta($user->ID,'first_name',true);$name=$first!==''?$first:$user->display_name;
   $title='تولدت مبارک! 🎂';$body='روز تولدت مبارک '.$name.' عزیز! خانوادهٔ موسیقایی تناچه برات سالی پر از شادی، سلامتی و موسیقی آرزو می‌کنه. ❤️';
   $id=wp_insert_post(['post_type'=>self::TYPE,'post_status'=>'publish','post_title'=>$title,'post_content'=>$body],true);
   if(is_wp_error($id)||!$id){delete_option($marker);continue;}
   update_post_meta($id,'_tn_url','family');update_post_meta($id,'_tn_recipient_user',(int)$user->ID);
   update_option($marker,(int)$id,false);$sent++;
   self::push($title,$body,'family',(int)$user->ID);
  }
  return ['created'=>$sent,'already_sent'=>$skipped];
 }
 static function menu(){add_submenu_page('edit.php?post_type='.self::TYPE,'تنظیمات Firebase','تنظیمات Firebase','manage_options','tenace-firebase-settings',[__CLASS__,'settings']);}
 static function settings(){if(!current_user_can('manage_options'))return;if(isset($_POST['tn_save'])&&check_admin_referer('tn_save')){$raw=wp_unslash($_POST['service_account']??'');$checked=self::validate_service_account($raw);if(is_wp_error($checked)){echo '<div class="notice notice-error"><p>'.esc_html($checked->get_error_message()).'</p></div>';}else{update_option(self::OPT,$raw,false);echo '<div class="notice notice-success"><p>تنظیمات Firebase معتبر است و ذخیره شد.</p></div>';}}if(isset($_POST['tn_send'])&&check_admin_referer('tn_send')){$title=sanitize_text_field(wp_unslash($_POST['title']??''));$body=sanitize_textarea_field(wp_unslash($_POST['body']??''));$url=esc_url_raw(wp_unslash($_POST['url']??''));$recipient=absint($_POST['recipient_id']??0);$member=$recipient?get_user_by('id',$recipient):true;if($recipient&&(!$member||!in_array('tenace_member',(array)$member->roles,true)))$member=false;if($title&&$body&&$member){$id=wp_insert_post(['post_type'=>self::TYPE,'post_status'=>'publish','post_title'=>$title,'post_content'=>$body]);if($id){update_post_meta($id,'_tn_url',$url);if($recipient)update_post_meta($id,'_tn_recipient_user',$recipient);$p=self::push($title,$body,$url,$recipient);$who=$recipient?'برای '.get_user_by('id',$recipient)->display_name:'به‌صورت عمومی';echo '<div class="notice notice-info"><p>'.esc_html($who).' · '.(is_wp_error($p)?esc_html($p->get_error_message()):'ارسال موفق: '.(int)$p['sent'].' · ناموفق: '.(int)$p['failed']).'</p></div>';}}else{echo '<div class="notice notice-error"><p>عنوان، متن و عضو معتبر را بررسی کن.</p></div>';}}echo '<div class="wrap"><h1>اعلان‌های TENACE</h1><h2>ارسال اعلان</h2><p>برای ارسال به همه، گزینهٔ عمومی را انتخاب کن؛ برای پیام خصوصی، یک عضو را مشخص کن.</p><p><strong>تبریک تولد خودکار:</strong> هر روز ساعت ۹ صبح بر اساس منطقهٔ زمانی تنظیم‌شده در وردپرس بررسی می‌شود و به اعضایی که تاریخ تولدشان امروز است، فقط یک بار در سال اعلان خصوصی می‌فرستد.</p><form method="post">';wp_nonce_field('tn_send');$members=get_users(['role'=>'tenace_member','number'=>500,'orderby'=>'display_name','order'=>'ASC','fields'=>['ID','display_name']]);echo '<p><label for="tn_recipient"><strong>گیرنده</strong></label><br><select class="regular-text" id="tn_recipient" name="recipient_id"><option value="0">ارسال عمومی برای همه اعضا</option>';foreach($members as $member)echo '<option value="'.(int)$member->ID.'">'.esc_html($member->display_name).'</option>';echo '</select></p><p><input class="regular-text" name="title" placeholder="عنوان اعلان" required></p><p><textarea class="large-text" rows="3" name="body" placeholder="متن اعلان" required></textarea></p><p><input class="regular-text" name="url" value="notifications" placeholder="شناسه مسیر داخل اپ (مثلاً learning)"></p><p><button class="button button-primary" name="tn_send" value="1">ارسال اعلان</button></p></form><hr><h2>کلید Firebase Service Account</h2><p>محتوای فایل JSON حساب سرویس Firebase را اینجا وارد کن؛ این کلید فقط در تنظیمات خصوصی وردپرس ذخیره می‌شود.</p><form method="post">';wp_nonce_field('tn_save');echo '<textarea class="large-text code" rows="12" name="service_account">'.esc_textarea(get_option(self::OPT,'' )).'</textarea><p><button class="button" name="tn_save" value="1">ذخیره کلید</button></p></form></div>';}
}
TENACE_Notifications::init();
