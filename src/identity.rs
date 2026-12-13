use axum::{extract::{State,Form},response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,rows};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS identity_providers(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE,protocol TEXT NOT NULL CHECK(protocol IN ('SAML 2.0','OpenID Connect')),issuer TEXT NOT NULL UNIQUE,metadata_url TEXT NOT NULL,client_id TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP); CREATE TABLE IF NOT EXISTS identity_links(provider_id INTEGER NOT NULL REFERENCES identity_providers(id),subject TEXT NOT NULL,username TEXT NOT NULL REFERENCES staff_users(username),PRIMARY KEY(provider_id,subject),UNIQUE(provider_id,username));")
}
fn https_url(s:&str)->bool{ s.starts_with("https://")&&s.len()>8&&s.len()<=1000&&!s.chars().any(|c|c.is_whitespace()||c.is_control()) }
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="identity" class="workspace"><div class="eyebrow">IDENTITY MANAGEMENT</div><h2>Identity provider configuration</h2><p>Prepare SAML 2.0 and OpenID Connect provider records. External sign-in is not enabled: token and assertion validation, trust configuration and callback handling remain pending. Existing local login and MFA remain active.</p><form method="post" action="/identity-providers"><label>Provider name <input name="name" maxlength="100" required></label><label>Protocol <select name="protocol"><option>SAML 2.0</option><option>OpenID Connect</option></select></label><label>Issuer identifier <input name="issuer" maxlength="1000" required></label><label>Metadata or discovery HTTPS URL <input type="url" name="metadata_url" maxlength="1000" required></label><label>Client or SP entity ID <input name="client_id" maxlength="500" required></label><button>Register provider draft</button></form><form method="post" action="/identity-links"><label>Provider ID <input name="provider_id" type="number" min="1" required></label><label>Immutable external subject <input name="subject" maxlength="500" required></label><label>Existing staff username <input name="username" maxlength="64" required></label><button>Map identity draft</button></form><div class="tablewrap"><table><thead><tr><th>ID</th><th>Provider</th><th>Protocol</th><th>Issuer</th><th>Metadata URL</th><th>Client / entity ID</th><th>Status</th></tr></thead><tbody>"#);
 h.push_str(&rows(c,"SELECT CAST(id AS TEXT),name,protocol,issuer,metadata_url,client_id,'Draft - inactive' FROM identity_providers ORDER BY name").map_err(err)?.join(""));
 h.push_str(r#"</tbody></table></div><h2>Identity mappings</h2><div class="tablewrap"><table><thead><tr><th>Provider</th><th>Subject</th><th>Local account</th></tr></thead><tbody>"#);
 h.push_str(&rows(c,"SELECT p.name,l.subject,l.username FROM identity_links l JOIN identity_providers p ON p.id=l.provider_id ORDER BY p.name,l.username").map_err(err)?.join(""));
 h.push_str("</tbody></table></div></section>");Ok(())
}
#[derive(Deserialize)]pub struct Provider{name:String,protocol:String,issuer:String,metadata_url:String,client_id:String}
pub async fn provider(State(db):State<Db>,Form(f):Form<Provider>)->Result<Redirect,Err>{
 if !valid(&f.name,100)||!valid(&f.issuer,1000)||!https_url(&f.metadata_url)||!valid(&f.client_id,500)||!matches!(f.protocol.as_str(),"SAML 2.0"|"OpenID Connect"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 c.execute("INSERT INTO identity_providers(name,protocol,issuer,metadata_url,client_id) VALUES(?1,?2,?3,?4,?5)",params![f.name.trim(),f.protocol,f.issuer.trim(),f.metadata_url,f.client_id.trim()]).map_err(|_|bad())?;
 Ok(Redirect::to("/#identity"))
}
#[derive(Deserialize)]pub struct Link{provider_id:i64,subject:String,username:String}
pub async fn link(State(db):State<Db>,Form(f):Form<Link>)->Result<Redirect,Err>{
 let user=f.username.trim().to_ascii_lowercase();if !crate::staff_name(&user)||!valid(&f.subject,500)||f.subject.trim()!=f.subject{return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute("INSERT INTO identity_links(provider_id,subject,username) SELECT ?1,?2,username FROM staff_users WHERE username=?3 AND enabled=1",params![f.provider_id,f.subject,user]).map_err(|_|bad())?!=1{return Err(bad())}
 Ok(Redirect::to("/#identity"))
}
#[cfg(test)]mod tests{use super::*;#[test]fn https_only(){assert!(https_url("https://id.example/metadata"));assert!(!https_url("http://id.example"));assert!(!https_url("https://id.example/a b"));}}
