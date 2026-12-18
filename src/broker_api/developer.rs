//! Developer portal and aggregate usage counters. Never stores requests or credentials.
use axum::{extract::{State,Extension},http::{StatusCode,header},response::{Html,IntoResponse,Response}};
use rusqlite::{Connection,params};
use crate::{Db,Err,err,bad,escape,portal::Principal};

pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS broker_api_usage_daily(
   day INTEGER NOT NULL, key_id INTEGER NOT NULL REFERENCES broker_api_keys(id),
   endpoint TEXT NOT NULL CHECK(endpoint IN ('jobs','intake','request_status')),
   result_class INTEGER NOT NULL CHECK(result_class BETWEEN 2 AND 5),
   requests INTEGER NOT NULL CHECK(requests>0),
   PRIMARY KEY(day,key_id,endpoint,result_class));
 CREATE INDEX IF NOT EXISTS broker_api_usage_key_day ON broker_api_usage_daily(key_id,day);")
}
/// Only requests that passed credential authentication are counted. No raw URLs, IPs,
/// authorization values, request bodies, responses or candidate data are stored.
pub fn record(c:&mut Connection,key:i64,endpoint:&str,status:u16,ts:i64)->rusqlite::Result<()>{
 if key<=0||ts<=0||!(200..=599).contains(&status)||!matches!(endpoint,"jobs"|"intake"|"request_status"){return Ok(())}
 let day=ts/86400;
 let tx=c.transaction()?;
 tx.execute("INSERT INTO broker_api_usage_daily(day,key_id,endpoint,result_class,requests) VALUES(?1,?2,?3,?4,1)
 ON CONFLICT(day,key_id,endpoint,result_class) DO UPDATE SET requests=requests+1",params![day,key,endpoint,i64::from(status/100)])?;
 tx.execute("DELETE FROM broker_api_usage_daily WHERE day<?1",params![day-29])?;
 tx.commit()
}
fn table(c:&Connection,company:Option<i64>,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<h3>Credential inventory</h3><p>Secret values cannot be recovered here. Contact your NovaStaff administrator to issue or revoke a machine credential.</p><div class="tablewrap"><table><tr><th>ID</th><th>Company</th><th>Label</th><th>Scope</th><th>Status</th><th>Expires UTC</th></tr>"#);
 let mut q=c.prepare("SELECT k.id,c.name,k.label,k.scope,CASE WHEN k.revoked_at IS NOT NULL THEN 'Revoked' WHEN k.expires_at<=CAST(strftime('%s','now') AS INTEGER) THEN 'Expired' ELSE 'Active' END,datetime(k.expires_at,'unixepoch') FROM broker_api_keys k JOIN companies c ON c.id=k.company_id WHERE (?1 IS NULL OR k.company_id=?1) ORDER BY k.id DESC LIMIT 200").map_err(err)?;
 let rows=q.query_map(params![company],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?))).map_err(err)?;
 for row in rows{let(id,co,label,scope,status,expiry)=row.map_err(err)?;h.push_str(&format!("<tr><td>{id}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",escape(&co),escape(&label),escape(&scope),escape(&status),escape(&expiry)));}
 h.push_str("</table></div><h3>Authenticated API usage — last 7 UTC days</h3><p>Approximate operational counters, not a billing record or security audit. Requests rejected before authentication are not counted.</p><div class='tablewrap'><table><tr><th>Credential</th><th>Company</th><th>Endpoint</th><th>2xx</th><th>3xx</th><th>4xx</th><th>5xx</th><th>Total</th></tr>");
 let mut q=c.prepare("SELECT k.id,c.name,u.endpoint,SUM(CASE WHEN u.result_class=2 THEN u.requests ELSE 0 END),SUM(CASE WHEN u.result_class=3 THEN u.requests ELSE 0 END),SUM(CASE WHEN u.result_class=4 THEN u.requests ELSE 0 END),SUM(CASE WHEN u.result_class=5 THEN u.requests ELSE 0 END),SUM(u.requests) FROM broker_api_usage_daily u JOIN broker_api_keys k ON k.id=u.key_id JOIN companies c ON c.id=k.company_id WHERE (?1 IS NULL OR k.company_id=?1) AND u.day BETWEEN CAST(strftime('%s','now') AS INTEGER)/86400-6 AND CAST(strftime('%s','now') AS INTEGER)/86400 GROUP BY k.id,c.name,u.endpoint ORDER BY k.id DESC,u.endpoint LIMIT 300").map_err(err)?;
 let rows=q.query_map(params![company],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?,r.get::<_,i64>(5)?,r.get::<_,i64>(6)?,r.get::<_,i64>(7)?))).map_err(err)?;
 for row in rows{let(id,co,route,ok,redirect,client,server,total)=row.map_err(err)?;h.push_str(&format!("<tr><td>{id}</td><td>{}</td><td>{}</td><td>{ok}</td><td>{redirect}</td><td>{client}</td><td>{server}</td><td>{total}</td></tr>",escape(&co),escape(&route)));}
 h.push_str("</table></div>");Ok(())
}
fn docs(h:&mut String,spec_url:&str){
 h.push_str(r#"<h3>Integration reference</h3><p>Use a machine credential with the correct scope and HTTPS. Do not send credentials through URLs, browser cookies or query strings. The API is limited to 60 authenticated requests per credential per UTC minute.</p><table><tr><th>Method and endpoint</th><th>Scope</th></tr><tr><td><code>GET /api/v1/broker/jobs?after=0</code></td><td>jobs:read</td></tr><tr><td><code>POST /api/v1/broker/requests</code></td><td>requests:write</td></tr><tr><td><code>GET /api/v1/broker/requests/{id}</code></td><td>requests:write</td></tr></table><p>Requests use a company-unique external reference for retry safety. Send the same content to retrieve the existing receipt. Modified content under the same reference returns 409. Only staffing requirements, not personal worker data.</p>"#);
 h.push_str(&format!("<p><a href='{}' download='novastaff-broker-v1.json'>Download OpenAPI specification</a></p>",escape(spec_url)));
}
pub fn render_admin(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str("<section class='workspace' id='developer-portal'><h2>Developer portal</h2>");
 docs(h,"/broker-api/openapi.json");table(c,None,h)?;h.push_str("</section>");Ok(())
}
pub async fn company_home(State(db):State<Db>,Extension(actor):Extension<Principal>)->Result<Html<String>,Err>{
 let c=db.lock().map_err(|_|bad())?;
 let (id,name):(i64,String)=c.query_row("SELECT a.company_id,c.name FROM company_portal_accounts a JOIN staff_users u ON u.username=a.username JOIN companies c ON c.id=a.company_id WHERE a.username=?1 AND u.enabled=1",params![actor.0],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|(StatusCode::FORBIDDEN,"Company account required".into()))?;
 let mut h=String::from(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NovaStaff developer portal</title><style>body{font:15px system-ui;background:#f5f7fa;color:#182536;max-width:1000px;margin:32px auto;padding:20px}section{background:white;padding:24px;margin:20px 0;border-radius:12px}.tablewrap{overflow:auto}table{width:100%;border-collapse:collapse}td,th{padding:10px;text-align:left;border-bottom:1px solid #ddd}a{color:#176d69}code{overflow-wrap:anywhere}</style></head><body><img src="/assets/brand/logo-light.svg" width="220" alt="NovaStaff"><p><a href="/company-portal">Back to company portal</a></p><section>"#);
 h.push_str(&format!("<h1>{} — Developer portal</h1>",escape(&name)));
 h.push_str(if super::enabled(){"<p>API enabled.</p>"}else{"<p>API disabled by the server administrator.</p>"});
 docs(&mut h,"/company-portal/developer/openapi.json");table(&c,Some(id),&mut h)?;
 h.push_str("</section></body></html>");Ok(Html(h))
}
pub async fn spec()->Response{
 ([(header::CONTENT_TYPE,"application/json"),(header::CACHE_CONTROL,"no-store")],include_str!("../../docs/broker-api-v1.openapi.json")).into_response()
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn aggregates_and_retention(){
 let mut c=Connection::open_in_memory().unwrap();
 c.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE broker_api_keys(id INTEGER PRIMARY KEY); INSERT INTO broker_api_keys VALUES(1),(2);").unwrap();init(&c).unwrap();
 record(&mut c,1,"jobs",200,86400).unwrap();
 record(&mut c,1,"jobs",200,86401).unwrap();
 record(&mut c,2,"jobs",404,86402).unwrap();
 assert_eq!(c.query_row("SELECT requests FROM broker_api_usage_daily WHERE key_id=1",[],|r|r.get::<_,i64>(0)).unwrap(),2);
 record(&mut c,1,"jobs",201,31*86400).unwrap();
 assert_eq!(c.query_row("SELECT COUNT(*) FROM broker_api_usage_daily",[],|r|r.get::<_,i64>(0)).unwrap(),1);
 }
}
