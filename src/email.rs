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
 h.push_str(r#"<section id="email-delivery" class="workspace"><div class="eyebrow">COMMUNICATIONS</div><h2>Email delivery queue</h2><p>Record a verified recipient address and permission to receive email before enabling delivery. Messages contain only a generic portal activity alert. Existing pending alerts are cancelled when recipient settings change. A send already in progress may finish. SMTP is configured through the server credential file. Interrupted Sending entries require administrator reconciliation; failed sends retry up to five attempts.</p><form method="post" action="/email-recipient"><label>Portal username <input name="username" maxlength="64" required></label><label>Verified email <input name="address" type="email" maxlength="254" required></label><label>Delivery <select name="enabled"><option value="0">Disabled</option><option value="1">Enabled with consent</option></select></label><button>Save recipient</button></form><table><thead><tr><th>Account</th><th>Email</th><th>Status</th></tr></thead><tbody>"#);
 h.push_str(&crate::rows(c,"SELECT username,address,CASE enabled WHEN 1 THEN 'Enabled' ELSE 'Disabled' END FROM email_recipients ORDER BY username").map_err(err)?.join(""));
 h.push_str("</tbody></table><h2>Delivery history</h2><table><thead><tr><th>ID</th><th>Account</th><th>Status</th><th>Attempts</th><th>Updated UTC</th></tr></thead><tbody>");
 h.push_str(&crate::rows(c,"SELECT CAST(id AS TEXT),username,status,CAST(attempts AS TEXT),updated_at FROM email_outbox ORDER BY id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</tbody></table>");h.push_str(if config().is_some(){"<p>SMTP configuration: enabled and parsed. Delivery connectivity is not verified.</p>"}else{"<p>SMTP configuration: disabled or invalid. No new delivery worker will start until configured and restarted.</p>"});h.push_str(r#"<h2>Smart mail discovery</h2><p>Look up secure SMTP and IMAP recommendations using only your email domain. Nothing is changed; no password is requested or sent.</p><form method="post" action="/email-discovery"><label>Email domain <input name="domain" maxlength="253" placeholder="example.com" required></label><button>Discover settings</button></form>"#);h.push_str("</section>");Ok(())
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
 let message=address.parse::<lettre::message::Mailbox>().ok().and_then(|to|lettre::Message::builder().from(smtp.from.clone()).to(to).subject("NovaStaff | New portal activity").multipart(lettre::message::MultiPart::alternative_plain_html(PLAIN.to_string(),HTML.to_string())).ok());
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

const PLAIN:&str="NovaStaff\n\nYou have a new portal notification.\nSign in using your usual trusted portal address to review it.\nThis automated message contains no staffing or financial details. Never send your password by email.";
const HTML:&str=r#"<!doctype html><html lang="en"><body style="margin:0;background:#eef2f6;font-family:Arial,sans-serif;color:#182536"><table role="presentation" width="100%" cellspacing="0" cellpadding="24"><tr><td align="center"><table role="presentation" width="100%" style="max-width:580px;background:white;border-radius:12px" cellspacing="0" cellpadding="24"><tr><td style="background:#182536;color:white;font-size:24px;font-weight:bold">Nova<span style="color:#5ed1c6">Staff</span></td></tr><tr><td><p style="color:#176d69;font-weight:bold">ACCOUNT ACTIVITY</p><h1 style="font-size:24px">You have a new notification</h1><p>Sign in using your usual trusted NovaStaff portal address to review your update.</p><p style="font-size:13px;color:#566579">This automated message contains no staffing or financial details. Never send your password by email.</p></td></tr></table></td></tr></table></body></html>"#;
#[cfg(test)]mod tests{use super::*;#[test]fn template_privacy(){assert!(PLAIN.contains("NovaStaff"));assert!(HTML.contains("Nova"));assert!(!HTML.contains("http://"));assert!(!HTML.contains("https://"));}}

mod discovery;
#[derive(Deserialize)]
pub struct DiscoveryRequest{domain:String}
pub async fn discover_mail(
    actor:Option<axum::Extension<crate::admin_settings::AdminActor>>,
    Form(f):Form<DiscoveryRequest>,
)->axum::response::Response{
    use axum::{http::StatusCode,response::{Html,IntoResponse}};
    if actor.is_none(){return StatusCode::FORBIDDEN.into_response();}
    let Some(d)=discovery::domain(&f.domain) else{
        return (StatusCode::BAD_REQUEST,"Enter a DNS email domain only (for example, example.com).").into_response();
    };
    static BUSY:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
    use std::sync::atomic::Ordering;
    if BUSY.compare_exchange(false,true,Ordering::AcqRel,Ordering::Acquire).is_err(){
        return (StatusCode::SERVICE_UNAVAILABLE,"Mail discovery is in progress; try again shortly.").into_response();
    }
    let query=d.clone();
    let Ok(report)=tokio::task::spawn_blocking(move||{
        struct Reset;
        impl Drop for Reset {fn drop(&mut self){BUSY.store(false,Ordering::Release);}}
        let _reset=Reset;
        discovery::discover(&query)
    }).await else{return StatusCode::SERVICE_UNAVAILABLE.into_response();};
    let mut html=format!("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>NovaStaff mail discovery</title></head><body><main><h1>Mail settings for {}</h1><p>Recommendations only. No mail server was contacted, no credentials sent, and no settings changed.</p>",crate::escape(&d));
    if report.unavailable>0{html.push_str("<p>One or more DNS lookups were unavailable. Confirm settings with your email provider. The optional host DNS utility may be missing.</p>");}
    if report.candidates.is_empty(){html.push_str("<p>No supported secure mail endpoints found. Enter verified settings through your server administrator instead.</p>");}
    else{
        html.push_str("<table><thead><tr><th>Protocol</th><th>Host</th><th>Port</th><th>Security</th><th>Source</th><th>Authentication</th></tr></thead><tbody>");
        for c in report.candidates{
            html.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",c.protocol,crate::escape(&c.host),c.port,c.security,c.source,c.auth));
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("<p>SMTP delivery remains managed by the protected server credential file. Verify the endpoint and certificate, obtain a new credential for the chosen endpoint, and have your server administrator configure it. Never reuse an automatic saved password after an endpoint changes. NovaStaff does not currently retrieve mail with IMAP or support OAuth-only SMTP.</p><p><a href=\"/#email-delivery\">Back to Email delivery</a></p></main></body></html>");
    Html(html).into_response()
}
