<?php
/**
 * Plugin Name: TENACE Practice Coach
 * Description: Secure practice reports and teacher feedback for TENACE.
 * Version: 1.0.0
 */
if (!defined('ABSPATH')) exit;
final class TENACE_Practice_Coach {
 const NS='tenace/v1'; const TYPE='tenace_practice_report';
 public static function init(){add_action('init',[__CLASS__,'type']);add_action('rest_api_init',[__CLASS__,'routes']);}
 public static function type(){register_post_type(self::TYPE,['labels'=>['name'=>'TENACE Practice Reports','singular_name'=>'Practice Report'],'public'=>false,'show_ui'=>true,'show_in_rest'=>false,'supports'=>['title','editor','author'],'capability_type'=>'post','map_meta_cap'=>true,'menu_icon'=>'dashicons-welcome-learn-more']);}
 private static function b64($s){return rtrim(strtr(base64_encode($s),'+/','-_'),'=');}
 private static function uid($token){$p=explode('.',(string)$token);if(count($p)!==2)return 0;$sig=self::b64(hash_hmac('sha256',$p[0],wp_salt('auth'),true));if(!hash_equals($sig,$p[1]))return 0;$d=json_decode(base64_decode(strtr($p[0],'-_','+/')),true);return $d&&!empty($d['uid'])&&!empty($d['exp'])&&(int)$d['exp']>=time()?(int)$d['uid']:0;}
 public static function auth($r){$h=$r->get_header('authorization');$id=$h&&stripos($h,'Bearer ')===0?self::uid(substr($h,7)):0;if(!$id||!get_user_by('id',$id))return new WP_Error('tenace_auth','Please sign in.',['status'=>401]);wp_set_current_user($id);return true;}
 public static function teacher($r){$a=self::auth($r);if(is_wp_error($a))return $a;if(!current_user_can('manage_options'))return new WP_Error('tenace_forbidden','دسترسی استاد لازم است.',['status'=>403]);return true;}
 public static function routes(){
  register_rest_route(self::NS,'/practice-reports',[
   ['methods'=>WP_REST_Server::READABLE,'callback'=>[__CLASS__,'listing'],'permission_callback'=>[__CLASS__,'auth']],
   ['methods'=>WP_REST_Server::CREATABLE,'callback'=>[__CLASS__,'create'],'permission_callback'=>[__CLASS__,'auth']]
  ]);
  register_rest_route(self::NS,'/practice-reports/(?P<id>\\d+)/feedback',['methods'=>'POST','callback'=>[__CLASS__,'feedback'],'permission_callback'=>[__CLASS__,'teacher']]);
 }
 private static function coach($m,$rating,$difficulty,$notes){
  $a=[];$a[]=$m<15?'جلسه کوتاه بوده؛ فردا یک جلسهٔ ۱۵ تا ۲۰ دقیقه‌ای هدفمند انجام بده.':($m>=90?'جلسه طولانی بوده؛ بین بخش‌ها استراحت کن و کیفیت صدا را فدای زمان نکن.':'مدت تمرین مناسب است؛ همین نظم را حفظ کن و کیفیت اجرا را معیار اصلی قرار بده.');
  $a[]=($rating<=2||$difficulty>=4)?'بخش دشوار را کوچک کن، تمپو را ۱۰ تا ۱۵ درصد پایین بیاور و پس از سه اجرای دقیق سرعت را بالا ببر.':(($rating>=4&&$difficulty<=2)?'تمرین خوب پیش رفته؛ فقط در صورت حفظ دقت، تمپو را ۲ تا ۴ واحد افزایش بده.':'برای جلسه بعد یک هدف کوچک و قابل‌اندازه‌گیری انتخاب کن؛ مثلاً اجرای دقیق یک عبارت بدون توقف.');
  if($notes)$a[]='یادداشتت ثبت شد؛ در گزارش بعدی بنویس این مشکل کمتر شده یا هنوز باقی است.';
  $a[]='این راهنمای اولیه بر اساس خودارزیابی توست؛ بازخورد اختصاصی استاد پس از بررسی گزارش در همین بخش نمایش داده می‌شود.';return $a;
 }
 private static function item($p){$u=get_user_by('id',(int)$p->post_author);return ['id'=>(int)$p->ID,'student_id'=>(int)$p->post_author,'student_name'=>$u?$u->display_name:'هنرجو','instrument'=>(string)get_post_meta($p->ID,'_tc_instrument',true),'minutes'=>(int)get_post_meta($p->ID,'_tc_minutes',true),'focus'=>(string)get_post_meta($p->ID,'_tc_focus',true),'repertoire'=>(string)get_post_meta($p->ID,'_tc_repertoire',true),'bpm'=>(int)get_post_meta($p->ID,'_tc_bpm',true),'difficulty'=>(int)get_post_meta($p->ID,'_tc_difficulty',true),'self_rating'=>(int)get_post_meta($p->ID,'_tc_rating',true),'notes'=>(string)$p->post_content,'date'=>get_post_time('c',true,$p),'auto_feedback'=>(array)get_post_meta($p->ID,'_tc_auto',true),'teacher_feedback'=>(string)get_post_meta($p->ID,'_tc_feedback',true),'next_assignment'=>(string)get_post_meta($p->ID,'_tc_next',true),'teacher_name'=>(string)get_post_meta($p->ID,'_tc_teacher',true),'status'=>get_post_meta($p->ID,'_tc_reviewed',true)?'reviewed':'pending'];}
 public static function listing($r){$all=$r->get_param('all')==='1'||$r->get_param('all')===1;if($all&&!current_user_can('manage_options'))return new WP_Error('tenace_forbidden','دسترسی استاد لازم است.',['status'=>403]);$q=new WP_Query(['post_type'=>self::TYPE,'post_status'=>'publish','posts_per_page'=>100,'orderby'=>'date','order'=>'DESC','author'=>$all?null:get_current_user_id(),'no_found_rows'=>true]);return ['reports'=>array_map([__CLASS__,'item'],$q->posts)];}
 public static function create($r){$m=(int)$r->get_param('minutes');$ins=sanitize_text_field((string)$r->get_param('instrument'));$focus=sanitize_text_field((string)$r->get_param('focus'));$rep=sanitize_text_field((string)$r->get_param('repertoire'));$bpm=(int)$r->get_param('bpm');$diff=(int)$r->get_param('difficulty');$rating=(int)$r->get_param('self_rating');$notes=sanitize_textarea_field((string)$r->get_param('notes'));if($m<1||$m>600||!$ins||!$focus||$diff<1||$diff>5||$rating<1||$rating>5||$bpm<0||$bpm>400)return new WP_Error('tenace_practice_invalid','اطلاعات تمرین کامل و معتبر نیست.',['status'=>400]);$id=wp_insert_post(['post_type'=>self::TYPE,'post_status'=>'publish','post_author'=>get_current_user_id(),'post_title'=>$ins.' · '.$focus.' · '.current_time('Y-m-d H:i'),'post_content'=>$notes],true);if(is_wp_error($id))return $id;foreach(['instrument'=>$ins,'minutes'=>$m,'focus'=>$focus,'repertoire'=>$rep,'bpm'=>$bpm,'difficulty'=>$diff,'rating'=>$rating] as $k=>$v)update_post_meta($id,'_tc_'.$k,$v);update_post_meta($id,'_tc_auto',self::coach($m,$rating,$diff,$notes));return new WP_REST_Response(self::item(get_post($id)),201);}
 public static function feedback($r){$id=(int)$r['id'];$p=get_post($id);if(!$p||$p->post_type!==self::TYPE||$p->post_status!=='publish')return new WP_Error('not_found','گزارش تمرین پیدا نشد.',['status'=>404]);$f=sanitize_textarea_field((string)$r->get_param('feedback'));$n=sanitize_textarea_field((string)$r->get_param('next_assignment'));if(!$f)return new WP_Error('tenace_feedback','متن بازخورد استاد الزامی است.',['status'=>400]);update_post_meta($id,'_tc_feedback',$f);update_post_meta($id,'_tc_next',$n);update_post_meta($id,'_tc_teacher',wp_get_current_user()->display_name);update_post_meta($id,'_tc_reviewed',current_time('mysql'));return ['saved'=>true,'report'=>self::item($p)];}
}
TENACE_Practice_Coach::init();
