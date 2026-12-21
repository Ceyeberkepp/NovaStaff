pub mod ownership;
use axum::{extract::{State,Form},response::Redirect};
use rusqlite::{Connection,params};use serde::Deserialize;use crate::{Db,Err,bad,err};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS webhook_destinations(subscription_id INTEGER PRIMARY KEY REFERENCES webhook_subscriptions(id),url TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")?;
 ownership::init(c)
}
// Accept a conservative HTTPS URL subset. DNS and egress checks are still required at delivery time.
pub(crate) fn destination(s:&str)->bool{
 if s.len()>1024||!s.is_ascii()||s.bytes().any(|b|b<=32||b>=127)||s.contains(['\\','?','#','%','@']){return false}
 let Some(rest)=s.strip_prefix("https://") else{return false};
 let Some((host,path))=rest.split_once('/') else{return false};
 if host.len()>253||host!=host.to_ascii_lowercase()||host.parse::<std::net::IpAddr>().is_ok(){return false}
 let labels:Vec<_>=host.split('.').collect();
 if labels.len()<2||!labels.iter().all(|l|!l.is_empty()&&l.len()<=63&&!l.starts_with('-')&&!l.ends_with('-')&&l.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')){return false}
 let tld=labels.last().unwrap();
 if tld.len()<2||!tld.bytes().all(|b|b.is_ascii_lowercase())||matches!(*tld,"local"|"localhost"|"internal"|"test"|"invalid"|"example"|"onion"|"lan"|"home"){return false}
 path.split('/').all(|p|p!="."&&p!=".."&&p.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b'~')))
}
#[derive(Deserialize)]pub struct Destination{id:i64,url:String}
pub async fn save(State(db):State<Db>,Form(f):Form<Destination>)->Result<Redirect,Err>{
 if f.id<=0||!destination(&f.url){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 let enabled:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM webhook_subscriptions WHERE id=?1 AND enabled=1)",params![f.id],|r|r.get(0)).map_err(err)?;
 if !enabled{return Err(bad())}
 tx.execute("INSERT INTO webhook_destinations(subscription_id,url,revision) VALUES(?1,?2,1) ON CONFLICT(subscription_id) DO UPDATE SET url=excluded.url,revision=revision+1,updated_at=CURRENT_TIMESTAMP",params![f.id,f.url]).map_err(err)?;
 tx.commit().map_err(err)?;Ok(Redirect::to("/#webhook-subscriptions"))
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<h3>Destination configuration</h3><p>Destination configuration does not authorize delivery. Verify ownership below. HTTPS hostnames and simple paths only; no credentials, query strings or custom ports.</p><form method="post" action="/webhook-destination"><label>Subscription ID <input name="id" type="number" min="1" required></label><label>HTTPS destination <input name="url" type="url" maxlength="1024" required></label><button>Save destination</button></form><div class="tablewrap"><table><tr><th>Subscription</th><th>Destination</th><th>Revision</th><th>Updated UTC</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(subscription_id AS TEXT),url,CAST(revision AS TEXT),updated_at FROM webhook_destinations ORDER BY subscription_id").map_err(err)?.join(""));h.push_str("</table></div>");ownership::render(c,h)
}
#[cfg(test)]mod tests{use super::*;#[test]fn strict_urls(){assert!(destination("https://hooks.example.com/v1/events"));for s in ["http://hooks.example.com/x","https://127.0.0.1/x","https://[::1]/x","https://localhost/x","https://host.internal/x","https://a.com:8443/x","https://a.com@b.com/x","https://a.com/x?q=1","https://a.com/%2e%2e","https://a.com/../x","https://a.com/x#frag","https://a.com\\x/y"]{assert!(!destination(s),"{s}");}}}
