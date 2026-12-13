use axum::{extract::{State,Form},response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch(r#"
 CREATE TABLE IF NOT EXISTS email_recipients(username TEXT PRIMARY KEY REFERENCES staff_users(username),address TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
 CREATE TABLE IF NOT EXISTS email_outbox(id INTEGER PRIMARY KEY,notification_id INTEGER NOT NULL UNIQUE REFERENCES portal_notifications(id),username TEXT NOT NULL REFERENCES staff_users(username),status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','Sending','Sent','Failed','Cancelled')),attempts INTEGER NOT NULL DEFAULT 0,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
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
 h.push_str(r#"<section id="email-delivery" class="workspace"><div class="eyebrow">COMMUNICATIONS</div><h2>Email delivery queue</h2><p>Record a verified recipient address and permission to receive email before enabling delivery. Messages contain only a generic portal activity alert. Existing queued alerts are cancelled when recipient settings change.</p><form method="post" action="/email-recipient"><label>Portal username <input name="username" maxlength="64" required></label><label>Verified email <input name="address" type="email" maxlength="254" required></label><label>Delivery <select name="enabled"><option value="0">Disabled</option><option value="1">Enabled with consent</option></select></label><button>Save recipient</button></form><table><thead><tr><th>Account</th><th>Email</th><th>Status</th></tr></thead><tbody>"#);
 h.push_str(&crate::rows(c,"SELECT username,address,CASE enabled WHEN 1 THEN 'Enabled' ELSE 'Disabled' END FROM email_recipients ORDER BY username").map_err(err)?.join(""));
 h.push_str("</tbody></table><h2>Delivery history</h2><table><thead><tr><th>ID</th><th>Account</th><th>Status</th><th>Attempts</th><th>Updated UTC</th></tr></thead><tbody>");
 h.push_str(&crate::rows(c,"SELECT CAST(id AS TEXT),username,status,CAST(attempts AS TEXT),updated_at FROM email_outbox ORDER BY id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table></section>");Ok(())
}
