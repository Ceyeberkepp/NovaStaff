use axum::{extract::{State,Form},response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch(r#"
 CREATE TABLE IF NOT EXISTS email_recipients(username TEXT PRIMARY KEY REFERENCES staff_users(username),address TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
 CREATE TABLE IF NOT EXISTS email_outbox(id INTEGER PRIMARY KEY,notification_id INTEGER NOT NULL UNIQUE REFERENCES portal_notifications(id),username TEXT NOT NULL REFERENCES staff_users(username),status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','Sending','Sent','Failed','Cancelled')),attempts INTEGER NOT NULL DEFAULT 0,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS email_queue_actions(id INTEGER PRIMARY KEY,outbox_id INTEGER NOT NULL REFERENCES email_outbox(id),action TEXT NOT NULL,reason TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
 CREATE TRIGGER IF NOT EXISTS queue_portal_email AFTER INSERT ON portal_notifications BEGIN
 INSERT INTO email_outbox(notification_id,username) SELECT NEW.id,NEW.username FROM email_recipients WHERE username=NEW.username AND enabled=1;
 END;
 "#)
}
#[derive(Deserialize)]pub struct Recipient{username:String,address:String,enabled:i64}
pub async fn recipient(State(db):State<Db>,Form(f):Form<Recipient>)->Result<Redirect,Err>{
 let user=f.username.trim().to_ascii_lowercase();
 let address=f.address.trim();
 if !crate::staff_name(&user)||!matches!(f.enabled,0|1)||address.len()>254||!address.is_ascii()||address.chars().any(|c|c.is_whitespace()||c.is_control())||address.split('@').count()!=2||address.starts_with('@')||address.ends_with('@'){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 if tx.execute("INSERT INTO email_recipients(username,address,enabled) SELECT username,?2,?3 FROM staff_users WHERE username=?1 AND enabled=1 AND (EXISTS(SELECT 1 FROM portal_accounts WHERE username=?1) OR EXISTS(SELECT 1 FROM company_portal_accounts WHERE username=?1)) ON CONFLICT(username) DO UPDATE SET address=excluded.address,enabled=excluded.enabled",params![user,address,f.enabled]).map_err(|_|bad())?!=1{return Err(bad())}
 tx.execute("UPDATE email_outbox SET status='Cancelled',updated_at=CURRENT_TIMESTAMP WHERE username=?1 AND status IN ('Pending','Failed')",params![user]).map_err(err)?;
 tx.commit().map_err(err)?;Ok(Redirect::to("/#email-delivery"))
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="email-delivery" class="workspace"><div class="eyebrow">COMMUNICATIONS</div><h2>Email delivery queue</h2><p>Record a verified recipient address and permission to receive email before enabling delivery. Messages contain only a generic portal activity alert. Existing pending alerts are cancelled when recipient settings change. A send already in progress may finish. SMTP is configured through the server credential file. Interrupted Sending entries require administrator reconciliation; failed sends retry up to five attempts.</p><form method="post" action="/email-recipient"><label>Portal username <input name="username" maxlength="64" required></label><label>Verified email <input name="address" type="email" maxlength="254" required></label><label>Delivery <select name="enabled"><option value="0">Disabled</option><option value="1">Enabled with consent</option></select></label><button>Save recipient</button></form><table><thead><tr><th>Account</th><th>Email</th><th>Status</th></tr></thead><tbody>"#);
 h.push_str(&crate::rows(c,"SELECT username,address,CASE enabled WHEN 1 THEN 'Enabled' ELSE 'Disabled' END FROM email_recipients ORDER BY username").map_err(err)?.join(""));
 h.push_str("</tbody></table><h2>Delivery history</h2><form method='post' action='/email-queue-action'><label>Queue ID <input name='id' type='number' min='1' required></label><label>Action <select name='action'><option value='cancel'>Cancel pending or failed</option><option value='retry'>Retry failed</option><option value='reconcile'>Close interrupted delivery</option></select></label><label>Reason / provider evidence <input name='reason' maxlength='300' required></label><button>Apply action</button></form><p>Retry requires an enabled recipient and a failed entry. Interrupted deliveries can be closed after 24 hours, never automatically resent. Closing does not confirm delivery.</p><table><thead><tr><th>ID</th><th>Account</th><th>Status</th><th>Attempts</th><th>Updated UTC</th></tr></thead><tbody>");
 h.push_str(&crate::rows(c,"SELECT CAST(id AS TEXT),username,status,CAST(attempts AS TEXT),updated_at FROM email_outbox ORDER BY id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table><h2>Manual queue actions</h2><table><thead><tr><th>Queue ID</th><th>Action</th><th>Reason</th><th>UTC</th></tr></thead><tbody>");
 h.push_str(&crate::rows(c,"SELECT CAST(outbox_id AS TEXT),action,reason,created_at FROM email_queue_actions ORDER BY id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table></section>");Ok(())
}

struct SmtpConfig{transport:lettre::SmtpTransport,from:lettre::message::Mailbox}
fn config()->Option<SmtpConfig>{
 use lettre::transport::smtp::authentication::Credentials;
 let dir=std::env::var("CREDENTIALS_DIRECTORY").ok()?;
 let raw=std::fs::read_to_string(std::path::Path::new(&dir).join("smtp")).ok()?;
 let entries:std::collections::HashMap<_,_>=raw.lines().filter_map(|line|line.split_once('=')).collect();
 if entries.get("ENABLED")!=Some(&"yes"){return None}
 let host=*entries.get("HOST")?;let port=entries.get("PORT").unwrap_or(&"465").parse::<u16>().ok()?;
 let from=entries.get("FROM")?.parse::<lettre::message::Mailbox>().ok()?;
 let username=entries.get("USERNAME")?.to_string();let password=entries.get("PASSWORD")?.to_string();
 if username.is_empty()||password.is_empty(){return None}
 let builder=match port{465=>lettre::SmtpTransport::relay(host).ok()?,587=>lettre::SmtpTransport::starttls_relay(host).ok()?,_=>return None};
 let transport=builder.port(port).credentials(Credentials::new(username,password)).timeout(Some(std::time::Duration::from_secs(20))).build();
 Some(SmtpConfig{transport,from})
}
fn deliver_one(db:&Db,smtp:&SmtpConfig)->rusqlite::Result<bool>{
 use lettre::Transport;
 use rusqlite::OptionalExtension;
 let item={
 let mut c=db.lock().map_err(|_|rusqlite::Error::InvalidQuery)?;
 let tx=c.transaction()?;
 tx.execute("UPDATE email_outbox SET status='Cancelled',updated_at=CURRENT_TIMESTAMP WHERE status IN ('Pending','Failed') AND NOT EXISTS(SELECT 1 FROM email_recipients r JOIN staff_users u ON u.username=r.username WHERE r.username=email_outbox.username AND r.enabled=1 AND u.enabled=1)",[])?;
 let row:Option<(i64,String)>=tx.query_row("SELECT o.id,r.address FROM email_outbox o JOIN email_recipients r ON r.username=o.username JOIN staff_users u ON u.username=o.username WHERE r.enabled=1 AND u.enabled=1 AND o.attempts<5 AND (o.status='Pending' OR (o.status='Failed' AND o.updated_at<=datetime('now','-5 minutes'))) ORDER BY o.id LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
 if let Some((id,_))=&row{tx.execute("UPDATE email_outbox SET status='Sending',attempts=attempts+1,updated_at=CURRENT_TIMESTAMP WHERE id=?1",params![id])?;}
 tx.commit()?;row};
 let Some((id,address))=item else{return Ok(false)};
 let message=address.parse::<lettre::message::Mailbox>().ok().and_then(|to|lettre::Message::builder().from(smtp.from.clone()).to(to).subject("NovaStaff | New portal activity").body("There is a new update in your NovaStaff account. Sign in using your usual trusted portal address to review it. This automated message contains no staffing or financial details.".to_string()).ok());
 let sent=message.map(|m|smtp.transport.send(&m).is_ok()).unwrap_or(false);
 let c=db.lock().map_err(|_|rusqlite::Error::InvalidQuery)?;
 c.execute("UPDATE email_outbox SET status=?1,updated_at=CURRENT_TIMESTAMP WHERE id=?2 AND status='Sending'",params![if sent{"Sent"}else{"Failed"},id])?;
 Ok(true)
}
pub fn start(db:Db){
 let Some(smtp)=config() else{return};
 std::thread::spawn(move||{
 // An interrupted send has unknown delivery outcome. Do not automatically resend it.
 loop{match deliver_one(&db,&smtp){Ok(true)=>std::thread::sleep(std::time::Duration::from_secs(2)),_=>std::thread::sleep(std::time::Duration::from_secs(15))}}
 });
}

#[derive(Deserialize)]pub struct QueueAction{id:i64,action:String,reason:String}
pub async fn queue_action(State(db):State<Db>,Form(f):Form<QueueAction>)->Result<Redirect,Err>{
 if !crate::valid(&f.reason,300)||f.id<=0{return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 let sql=match f.action.as_str(){
 "cancel"=>"UPDATE email_outbox SET status='Cancelled',updated_at=CURRENT_TIMESTAMP WHERE id=?1 AND status IN ('Pending','Failed')",
 "retry"=>"UPDATE email_outbox SET status='Pending',attempts=0,updated_at=CURRENT_TIMESTAMP WHERE id=?1 AND status='Failed' AND EXISTS(SELECT 1 FROM email_recipients r JOIN staff_users u ON u.username=r.username WHERE r.username=email_outbox.username AND r.enabled=1 AND u.enabled=1)",
 "reconcile"=>"UPDATE email_outbox SET status='Cancelled',updated_at=CURRENT_TIMESTAMP WHERE id=?1 AND status='Sending' AND updated_at<=datetime('now','-1 day')",
 _=>return Err(bad())};
 if tx.execute(sql,params![f.id]).map_err(err)?!=1{return Err(bad())}
 tx.execute("INSERT INTO email_queue_actions(outbox_id,action,reason) VALUES(?1,?2,?3)",params![f.id,f.action,f.reason.trim()]).map_err(err)?;
 tx.commit().map_err(err)?;Ok(Redirect::to("/#email-delivery"))
}
