use axum::{extract::{State,Form},Extension,response::Redirect,http::StatusCode};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,escape,rows};

/// Only the authenticated internal administrator guard may create this principal.
#[derive(Clone)]
pub struct AdminActor(pub String);

pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS business_settings(
 id INTEGER PRIMARY KEY CHECK(id=1), legal_name TEXT NOT NULL DEFAULT '', trade_name TEXT NOT NULL DEFAULT '',
 registration_state TEXT NOT NULL DEFAULT 'GA' CHECK(registration_state IN ('GA','TN','AL','FL')),
 address TEXT NOT NULL DEFAULT '', contact_email TEXT NOT NULL DEFAULT '', contact_phone TEXT NOT NULL DEFAULT '',
 ein_last4 TEXT NOT NULL DEFAULT '' CHECK(ein_last4='' OR (length(ein_last4)=4 AND ein_last4 NOT GLOB '*[^0-9]*')),
 payment_days INTEGER NOT NULL DEFAULT 30 CHECK(payment_days BETWEEN 0 AND 365),
 revision INTEGER NOT NULL DEFAULT 0 CHECK(revision>=0), updated_at TEXT NOT NULL DEFAULT '', updated_by TEXT NOT NULL DEFAULT '');
 INSERT OR IGNORE INTO business_settings(id) VALUES(1);
 CREATE TABLE IF NOT EXISTS administration_audit(id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TRIGGER IF NOT EXISTS administration_audit_no_update BEFORE UPDATE ON administration_audit BEGIN SELECT RAISE(ABORT,'Audit events cannot be edited'); END;
 CREATE TRIGGER IF NOT EXISTS administration_audit_no_delete BEFORE DELETE ON administration_audit BEGIN SELECT RAISE(ABORT,'Audit events cannot be deleted'); END;")
}
pub fn record(c:&Connection,actor:&AdminActor,action:&str,target:&str)->rusqlite::Result<()>{
 c.execute("INSERT INTO administration_audit(actor,action,target) VALUES(?1,?2,?3)",params![actor.0,action,target])?;Ok(())
}
#[derive(Deserialize)]
pub struct Settings {
 legal_name:String, trade_name:String, registration_state:String, address:String,
 contact_email:String, contact_phone:String, ein_last4:String, payment_days:i64, revision:i64
}
fn validate(f:&Settings)->bool{
 crate::valid(&f.legal_name,200)&&f.trade_name.len()<=200&&matches!(f.registration_state.as_str(),"GA"|"TN"|"AL"|"FL")
 &&f.address.len()<=500&&f.contact_email.len()<=254&&f.contact_phone.len()<=80
 &&(f.contact_email.is_empty()||(f.contact_email.contains('@')&&!f.contact_email.chars().any(char::is_whitespace)))
 &&(f.ein_last4.is_empty()||(f.ein_last4.len()==4&&f.ein_last4.bytes().all(|b|b.is_ascii_digit())))
 &&(0..=365).contains(&f.payment_days)&&f.revision>=0
}
fn save(c:&mut Connection,actor:&AdminActor,f:&Settings)->Result<(),Err>{
 if !validate(f){return Err(bad())}
 let tx=c.transaction().map_err(err)?;
 if tx.execute("UPDATE business_settings SET legal_name=?1,trade_name=?2,registration_state=?3,address=?4,contact_email=?5,contact_phone=?6,ein_last4=?7,payment_days=?8,revision=revision+1,updated_at=CURRENT_TIMESTAMP,updated_by=?9 WHERE id=1 AND revision=?10",
 params![f.legal_name.trim(),f.trade_name.trim(),f.registration_state,f.address.trim(),f.contact_email.trim(),f.contact_phone.trim(),f.ein_last4,f.payment_days,actor.0,f.revision]).map_err(err)?!=1{
  return Err((StatusCode::CONFLICT,"Settings changed since you opened the page. Reload and try again.".into()))
 }
 record(&tx,actor,"Updated company settings","Business profile").map_err(err)?;
 tx.commit().map_err(err)
}
pub async fn update(State(db):State<Db>,Extension(actor):Extension<AdminActor>,Form(f):Form<Settings>)->Result<Redirect,Err>{
 let mut c=db.lock().map_err(|_|bad())?;save(&mut c,&actor,&f)?;Ok(Redirect::to("/#business-settings"))
}
pub fn payment_days(c:&Connection)->rusqlite::Result<i64>{
 c.query_row("SELECT payment_days FROM business_settings WHERE id=1",[],|r|r.get(0))
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 let (legal,trade,state,address,email,phone,ein,days,revision,updated,actor)=c.query_row("SELECT legal_name,trade_name,registration_state,address,contact_email,contact_phone,ein_last4,payment_days,revision,updated_at,updated_by FROM business_settings WHERE id=1",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,i64>(7)?,r.get::<_,i64>(8)?,r.get::<_,String>(9)?,r.get::<_,String>(10)?))).map_err(err)?;
 h.push_str(&format!(r#"<section id="business-settings" class="workspace"><h2>Company settings</h2><p>Maintain your own staffing company profile. This does not register the company or establish tax or labor compliance.</p><form class="settings-form" method="post" action="/admin-settings"><input type="hidden" name="revision" value="{revision}"><label>Legal business name<input name="legal_name" required maxlength="200" value="{}"></label><label>Trade name / DBA<input name="trade_name" maxlength="200" value="{}"></label><label>Formation state<select name="registration_state">"#,escape(&legal),escape(&trade)));
 for item in ["GA","TN","AL","FL"]{h.push_str(&format!("<option{}>{item}</option>",if item==state{" selected"}else{""}));}
 h.push_str(&format!(r##"</select></label><label>Business mailing address<input name="address" maxlength="500" value="{}"></label><label>Business email<input type="email" name="contact_email" maxlength="254" value="{}"></label><label>Business phone<input name="contact_phone" maxlength="80" value="{}"></label><label>EIN last four digits<input name="ein_last4" inputmode="numeric" pattern="[0-9]{{4}}" maxlength="4" value="{}"><small>Optional reference only. Do not enter your full EIN.</small></label><label>Default partner payment terms (days)<input type="number" name="payment_days" min="0" max="365" required value="{days}"><small>Prefills the partner profile form. Existing terms change only when a partner profile is saved; issued invoices are unchanged.</small></label><div class="form-actions"><button type="submit">Save settings</button></div></form><p>{}</p><h3>Market operations</h3><div class="market-list"><span>Georgia</span><span>Tennessee</span><span>Alabama</span><span>Florida</span></div><p><a href="#compliance">Review state registration and compliance records</a></p></section>"##,escape(&address),escape(&email),escape(&phone),escape(&ein),if updated.is_empty(){"Company profile has not been configured.".into()}else{format!("Last updated {} UTC by {}.",escape(&updated),escape(&actor))}));
 h.push_str(r#"<section id="admin-audit" class="workspace"><h2>Administration audit history</h2><p>Recent recorded company settings, staff-account and permission-group changes. Passwords, authenticator secrets and business profile values are not included.</p><div class="toolbar"><input class="filter" type="search" placeholder="Search audit events" aria-label="Search audit events"></div><div class="tablewrap"><table><thead><tr><th>UTC date</th><th>Administrator</th><th>Action</th><th>Target</th></tr></thead><tbody>"#);
 let audit=rows(c,"SELECT created_at,actor,action,target FROM administration_audit ORDER BY id DESC LIMIT 200").map_err(err)?;
 h.push_str(&audit.join(""));h.push_str("</tbody></table></div>");
 if audit.is_empty(){h.push_str("<p class='empty'>No administration changes have been recorded yet.</p>");}
 h.push_str(r##"<p><a href="#admin-center">MFA recovery history</a> is recorded separately. Earlier actions are not backfilled.</p></section><section id="system-info" class="workspace"><h2>System information</h2><div class="cards">"##);
 let version:String=c.query_row("SELECT sqlite_version()",[],|r|r.get(0)).map_err(err)?;
 let fk:i64=c.query_row("PRAGMA foreign_keys",[],|r|r.get(0)).map_err(err)?;
 h.push_str(&format!("<div class='metric'><span>Application version</span><strong>{}</strong></div><div class='metric'><span>Database engine</span><strong>{}</strong></div><div class='metric'><span>Foreign key enforcement</span><strong>{}</strong></div></div><p>Database connection is responding. This is not a full health or backup check. Backups, restoration and updates remain server-managed at this stage.</p></section>",env!("CARGO_PKG_VERSION"),escape(&version),if fk==1{"On"}else{"Off"}));
 Ok(())
}
#[cfg(test)]
mod tests{
 use super::*;
 fn sample()->Settings{Settings{legal_name:"Example & Co".into(),trade_name:"".into(),registration_state:"GA".into(),address:"".into(),contact_email:"".into(),contact_phone:"".into(),ein_last4:"1234".into(),payment_days:45,revision:0}}
 #[test]fn settings_atomic_audit_and_conflict(){
  let mut c=Connection::open_in_memory().unwrap();init(&c).unwrap();init(&c).unwrap();
  assert_eq!(payment_days(&c).unwrap(),30);
  let a=AdminActor("admin".into());let f=sample();save(&mut c,&a,&f).unwrap();assert_eq!(payment_days(&c).unwrap(),45);
  assert_eq!(save(&mut c,&a,&f).unwrap_err().0,StatusCode::CONFLICT);
  assert_eq!(c.query_row("SELECT COUNT(*) FROM administration_audit",[],|r|r.get::<_,i64>(0)).unwrap(),1);
  assert!(c.execute("DELETE FROM administration_audit",[]).is_err());assert!(c.execute("UPDATE administration_audit SET target='x'",[]).is_err());
  let mut h=String::new();render(&c,&mut h).unwrap();assert!(h.contains("Example &amp; Co"));assert!(h.contains("value=\"45\""));
 }
 #[test]fn invalid_settings_never_persist(){
  let mut c=Connection::open_in_memory().unwrap();init(&c).unwrap();let a=AdminActor("admin".into());let mut f=sample();
  f.ein_last4="123456789".into();assert!(save(&mut c,&a,&f).is_err());f.ein_last4="".into();f.payment_days=366;assert!(save(&mut c,&a,&f).is_err());
  assert_eq!(payment_days(&c).unwrap(),30);assert_eq!(c.query_row("SELECT COUNT(*) FROM administration_audit",[],|r|r.get::<_,i64>(0)).unwrap(),0);
 }
}
