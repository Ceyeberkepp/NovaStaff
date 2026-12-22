//! Native, opt-in broker API. Browser sessions cannot authenticate API requests.
pub mod developer;
use axum::{extract::{State,Path,Query,Form,DefaultBodyLimit,Request,Extension},http::{HeaderMap,StatusCode,header},middleware::{self,Next},response::{Html,Redirect,Response,IntoResponse},routing::{get,post},Json,Router};
use rand::{rngs::OsRng,RngCore};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use crate::{Db,Err,bad,err};

const TTL:i64=90*86400;
const LIMIT:i64=60;
static API_SLOTS:tokio::sync::Semaphore=tokio::sync::Semaphore::const_new(16);
const PREFIX:&str="ns1_";
fn enabled()->bool{std::env::var("NOVASTAFF_BROKER_API").ok().as_deref()==Some("1")}
fn now()->i64{chrono::Utc::now().timestamp()}

pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS broker_api_keys(
 id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id),
 label TEXT NOT NULL, digest BLOB NOT NULL UNIQUE CHECK(length(digest)=32),
 scope TEXT NOT NULL CHECK(scope IN ('jobs:read','requests:write')),
 issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER,
 rate_minute INTEGER NOT NULL DEFAULT 0, rate_count INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS broker_api_requests(
 id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id),
 key_id INTEGER NOT NULL REFERENCES broker_api_keys(id), external_ref TEXT NOT NULL,
 title TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('GA','TN','AL','FL')),
 model TEXT NOT NULL CHECK(model IN ('W-2','1099','C2C','Direct hire')),
 openings INTEGER NOT NULL CHECK(openings BETWEEN 1 AND 10000),
 description TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Submitted'
 CHECK(status IN ('Submitted','Under review','Accepted','Declined')),
 review_note TEXT NOT NULL DEFAULT '', job_id INTEGER UNIQUE REFERENCES jobs(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(company_id,external_ref));")?;
 developer::init(c)?;c.execute_batch("CREATE TABLE IF NOT EXISTS broker_api_scope_denials(day INTEGER NOT NULL,key_id INTEGER NOT NULL REFERENCES broker_api_keys(id),requested_scope TEXT NOT NULL CHECK(requested_scope IN ('jobs:read','requests:write')),denials INTEGER NOT NULL CHECK(denials>0),PRIMARY KEY(day,key_id,requested_scope));")
}
fn digest(token:&str)->Option<[u8;32]>{
 let rest=token.strip_prefix(PREFIX)?;
 if rest.len()!=64||!rest.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return None}
 Some(Sha256::digest(token.as_bytes()).into())
}
fn bearer(headers:&HeaderMap)->Option<[u8;32]>{
 if headers.contains_key(header::COOKIE)||headers.contains_key(header::ORIGIN){return None}
 let vals=headers.get_all(header::AUTHORIZATION);let mut it=vals.iter();
 let s=it.next()?.to_str().ok()?.strip_prefix("Bearer ")?;
 if it.next().is_some(){return None} digest(s)
}
#[derive(Serialize)]pub struct Failure{error:&'static str}
type ApiError=(StatusCode,Json<Failure>);
fn fail(code:StatusCode,msg:&'static str)->ApiError{(code,Json(Failure{error:msg}))}
fn unavailable()->ApiError{fail(StatusCode::SERVICE_UNAVAILABLE,"Service unavailable")}
fn denied()->ApiError{fail(StatusCode::UNAUTHORIZED,"Invalid or expired API credential")}
fn invalid()->ApiError{fail(StatusCode::BAD_REQUEST,"Invalid request")}
#[derive(Clone,Debug,PartialEq,Eq)] pub struct Principal{key:i64,company:i64}
fn authenticate(c:&mut Connection,hash:&[u8;32],scope:&str,ts:i64)->Result<Principal,ApiError>{
 if ts<=0{return Err(unavailable())}
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|unavailable())?;
 let row=tx.query_row("SELECT id,company_id,scope,rate_minute,rate_count FROM broker_api_keys
 WHERE digest=?1 AND revoked_at IS NULL AND expires_at>?2",params![&hash[..],ts],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?))).optional().map_err(|_|unavailable())?;
 let Some((key,company,stored,minute,count))=row else{return Err(denied())};
 let current=ts/60;
 // A backwards clock must not reset an active window.
 let (window,used)=if current>minute{(current,0)}else{(minute,count)};
 if used>=LIMIT{return Err(fail(StatusCode::TOO_MANY_REQUESTS,"API rate limit exceeded"))}
 tx.execute("UPDATE broker_api_keys SET rate_minute=?2,rate_count=?3 WHERE id=?1",params![key,window,used+1]).map_err(|_|unavailable())?;
 if stored!=scope{
  let day=ts/86400;
  tx.execute("INSERT INTO broker_api_scope_denials(day,key_id,requested_scope,denials) VALUES(?1,?2,?3,1) ON CONFLICT(day,key_id,requested_scope) DO UPDATE SET denials=denials+1",params![day,key,scope]).map_err(|_|unavailable())?;
  tx.execute("DELETE FROM broker_api_scope_denials WHERE day<?1",params![day-29]).map_err(|_|unavailable())?;
  tx.commit().map_err(|_|unavailable())?;return Err(fail(StatusCode::FORBIDDEN,"API scope denied"))
 }
 tx.execute("DELETE FROM broker_api_scope_denials WHERE day<?1",params![ts/86400-29]).map_err(|_|unavailable())?;
 tx.commit().map_err(|_|unavailable())?;
 Ok(Principal{key,company})
}
fn auth(c:&mut Connection,h:&HeaderMap,scope:&str)->Result<Principal,ApiError>{
 if !enabled(){return Err(unavailable())}
 authenticate(c,&bearer(h).ok_or_else(denied)?,scope,now())
}
fn active(c:&Connection,p:&Principal,scope:&str)->Result<(),ApiError>{
 if !enabled(){return Err(unavailable())}
 let ok:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM broker_api_keys WHERE id=?1 AND company_id=?2 AND scope=?3 AND revoked_at IS NULL AND expires_at>?4)",params![p.key,p.company,scope,now()],|r|r.get(0)).map_err(|_|unavailable())?;
 if ok{Ok(())}else{Err(denied())}
}
#[derive(Deserialize)]pub struct Issue{company_id:i64,label:String,scope:String}
pub async fn issue(State(db):State<Db>,Extension(actor):Extension<crate::admin_settings::AdminActor>,Form(f):Form<Issue>)->Result<Html<String>,Err>{
 if f.company_id<=0||!crate::valid(&f.label,100)||!matches!(f.scope.as_str(),"jobs:read"|"requests:write"){return Err(bad())}
 let mut bytes=[0u8;32];OsRng.try_fill_bytes(&mut bytes).map_err(|_|bad())?;
 let token=format!("{PREFIX}{}",bytes.iter().map(|b|format!("{b:02x}")).collect::<String>());
 let hash=digest(&token).ok_or_else(bad)?;let ts=now();
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 tx.execute("INSERT INTO broker_api_keys(company_id,label,digest,scope,issued_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6)",params![f.company_id,f.label.trim(),&hash[..],f.scope,ts,ts+TTL]).map_err(err)?;
 let id=tx.last_insert_rowid();crate::admin_settings::record(&tx,&actor,"Issued broker API credential",&id.to_string()).map_err(err)?;tx.commit().map_err(err)?;
 // Existing administrator guard sets Cache-Control: no-store.
 Ok(Html(format!("<!doctype html><html><head><meta charset='utf-8'><title>NovaStaff API credential</title></head><body><h1>Copy the credential now</h1><p>Shown once. Expires in 90 days. Use only over HTTPS.</p><pre>{token}</pre><a href='/#broker-api'>Return</a></body></html>")))
}
#[derive(Deserialize)]pub struct Id{id:i64}
pub async fn revoke(State(db):State<Db>,Extension(actor):Extension<crate::admin_settings::AdminActor>,Form(f):Form<Id>)->Result<Redirect,Err>{
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 if tx.execute("UPDATE broker_api_keys SET revoked_at=?2 WHERE id=?1 AND revoked_at IS NULL",params![f.id,now()]).map_err(err)?!=1{return Err(bad())}
 crate::admin_settings::record(&tx,&actor,"Revoked broker API credential",&f.id.to_string()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#broker-api"))
}

#[derive(Deserialize)]pub struct Cursor{#[serde(default)] after:i64}
#[derive(Serialize)]pub struct Job{id:i64,title:String,state:String,model:String}
#[derive(Serialize)]pub struct Page<T>{items:Vec<T>,next_after:Option<i64>}
pub async fn jobs(State(db):State<Db>,Extension(p):Extension<Principal>,Query(q):Query<Cursor>)->Result<Json<Page<Job>>,ApiError>{
 let c=db.lock().map_err(|_|unavailable())?;active(&c,&p,"jobs:read")?;
 if q.after<0{return Err(invalid())}
 let mut stmt=c.prepare("SELECT id,title,state,model FROM jobs WHERE company_id=?1 AND id>?2 ORDER BY id LIMIT 51").map_err(|_|unavailable())?;
 let mut items=stmt.query_map(params![p.company,q.after],|r|Ok(Job{id:r.get(0)?,title:r.get(1)?,state:r.get(2)?,model:r.get(3)?})).map_err(|_|unavailable())?.collect::<rusqlite::Result<Vec<_>>>().map_err(|_|unavailable())?;
 let more=items.len()>50;items.truncate(50);
 let next_after=if more{items.last().map(|j|j.id)}else{None};
 Ok(Json(Page{items,next_after}))
}
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub struct Intake{external_ref:String,title:String,state:String,model:String,openings:i64,description:String}
fn valid_intake(f:&Intake)->bool{
 (1..=100).contains(&f.external_ref.len())&&f.external_ref.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))
 &&crate::valid(&f.title,200)&&!f.title.chars().any(char::is_control)
 &&crate::valid(&f.description,4000)&&!f.description.chars().any(|c|c.is_control()&&!matches!(c,'\n'|'\r'|'\t'))
 &&matches!(f.state.as_str(),"GA"|"TN"|"AL"|"FL")&&matches!(f.model.as_str(),"W-2"|"1099"|"C2C"|"Direct hire")&&(1..=10000).contains(&f.openings)
}
#[derive(Serialize)]pub struct Receipt{id:i64,external_ref:String,status:String,job_id:Option<i64>}
fn submit(c:&mut Connection,p:&Principal,f:&Intake)->Result<(StatusCode,Receipt),ApiError>{
 if !valid_intake(f){return Err(invalid())}
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_|unavailable())?;
 let n=tx.execute("INSERT INTO broker_api_requests(company_id,key_id,external_ref,title,state,model,openings,description)
 VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(company_id,external_ref) DO NOTHING",
 params![p.company,p.key,f.external_ref,f.title.trim(),f.state,f.model,f.openings,f.description.trim()]).map_err(|e|match e{rusqlite::Error::SqliteFailure(_,Some(ref message)) if message=="Reference already exists in manual intake"=>fail(StatusCode::CONFLICT,"External reference already used by manual intake"),_=>unavailable()})?;
 let (id,title,state,model,openings,description,status,job_id)=tx.query_row("SELECT id,title,state,model,openings,description,status,job_id FROM broker_api_requests WHERE company_id=?1 AND external_ref=?2",params![p.company,f.external_ref],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,Option<i64>>(7)?))).map_err(|_|unavailable())?;
 if title!=f.title.trim()||state!=f.state||model!=f.model||openings!=f.openings||description!=f.description.trim(){return Err(fail(StatusCode::CONFLICT,"External reference already used for different request"))}
 tx.commit().map_err(|_|unavailable())?;
 Ok((if n==1{StatusCode::CREATED}else{StatusCode::OK},Receipt{id,external_ref:f.external_ref.clone(),status,job_id}))
}
pub async fn intake(State(db):State<Db>,Extension(p):Extension<Principal>,Json(f):Json<Intake>)->Result<(StatusCode,Json<Receipt>),ApiError>{
 let mut c=db.lock().map_err(|_|unavailable())?;active(&c,&p,"requests:write")?;
 let (status,receipt)=submit(&mut c,&p,&f)?;Ok((status,Json(receipt)))
}
pub async fn request_status(State(db):State<Db>,Extension(p):Extension<Principal>,Path(id):Path<i64>)->Result<Json<Receipt>,ApiError>{
 let mut c=db.lock().map_err(|_|unavailable())?;active(&c,&p,"requests:write")?;
 let result=c.query_row("SELECT id,external_ref,status,job_id FROM broker_api_requests WHERE id=?1 AND company_id=?2",params![id,p.company],|r|Ok(Receipt{id:r.get(0)?,external_ref:r.get(1)?,status:r.get(2)?,job_id:r.get(3)?})).optional().map_err(|_|unavailable())?;
 Ok(Json(result.ok_or_else(||fail(StatusCode::NOT_FOUND,"Request not found"))?))
}

#[derive(Deserialize)]pub struct Review{id:i64,status:String,note:String}
pub async fn review(State(db):State<Db>,Extension(actor):Extension<crate::admin_settings::AdminActor>,Form(f):Form<Review>)->Result<Redirect,Err>{
 if !matches!(f.status.as_str(),"Under review"|"Accepted"|"Declined")||!crate::valid(&f.note,1000){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 if tx.execute("UPDATE broker_api_requests SET status=?2,review_note=?3 WHERE id=?1 AND status IN ('Submitted','Under review') AND job_id IS NULL",params![f.id,f.status,f.note.trim()]).map_err(err)?!=1{return Err(bad())}
 crate::admin_settings::record(&tx,&actor,"Reviewed broker API request",&f.id.to_string()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#broker-api"))
}
pub async fn convert(State(db):State<Db>,Extension(actor):Extension<crate::admin_settings::AdminActor>,Form(f):Form<Id>)->Result<Redirect,Err>{
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
 if tx.execute("INSERT INTO jobs(company_id,title,state,model) SELECT company_id,title,state,model FROM broker_api_requests WHERE id=?1 AND status='Accepted' AND job_id IS NULL",params![f.id]).map_err(err)?!=1{return Err(bad())}
 let job_id=tx.last_insert_rowid();
 if tx.execute("UPDATE broker_api_requests SET job_id=?2 WHERE id=?1 AND job_id IS NULL",params![f.id,job_id]).map_err(err)?!=1{return Err(bad())}
 crate::admin_settings::record(&tx,&actor,"Converted broker API request",&f.id.to_string()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#broker-api"))
}

async fn security(State(db):State<Db>,mut req:Request,next:Next)->Response{
 // Authenticate and charge the quota before parsing JSON or query parameters.
 let mut response=match API_SLOTS.try_acquire(){
  Err(_)=>fail(StatusCode::TOO_MANY_REQUESTS,"API busy").into_response(),
  Ok(_permit)=>{
   let endpoint=match req.uri().path(){"/api/v1/broker/jobs"=>"jobs","/api/v1/broker/requests"=>"intake",_=>"request_status"};
   let scope=if endpoint=="jobs"{"jobs:read"}else{"requests:write"};
   let principal={
    match db.lock(){
     Ok(mut c)=>auth(&mut c,req.headers(),scope),
     Err(_)=>Err(unavailable()),
    }
   };
   match principal{
    Ok(p)=>{let key=p.key;req.extensions_mut().insert(p);let result=next.run(req).await;if let Ok(mut c)=db.lock(){let _=developer::record(&mut c,key,endpoint,result.status().as_u16(),now());}result},
    Err(error)=>error.into_response(),
   }
  }
 };
 response.headers_mut().insert(header::CACHE_CONTROL,header::HeaderValue::from_static("no-store"));
 response.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS,header::HeaderValue::from_static("nosniff"));
 response
}
pub fn router(db:Db)->Router{
 Router::new().route("/api/v1/broker/jobs",get(jobs))
 .route("/api/v1/broker/requests",post(intake))
 .route("/api/v1/broker/requests/{id}",get(request_status))
 .layer(DefaultBodyLimit::max(8192)).layer(middleware::from_fn_with_state(db.clone(),security)).with_state(db)
}

pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="broker-api" class="workspace"><h2>Native broker API</h2><p>Issue company-bound machine credentials. Tokens expire after 90 days, are shown once and are revocable. Each scope is separate.</p><form method="post" action="/broker-api-issue"><label>Company ID <input type="number" min="1" name="company_id" required></label><label>Credential label <input name="label" maxlength="100" required></label><label>Scope <select name="scope"><option value="jobs:read">Read company jobs</option><option value="requests:write">Submit and track requests</option></select></label><button>Issue API credential</button></form><form method="post" action="/broker-api-revoke"><label>Credential ID <input name="id" type="number" min="1" required></label><button>Revoke API credential</button></form><div class="tablewrap"><table><tr><th>ID</th><th>Company</th><th>Label</th><th>Scope</th><th>Status</th><th>Expires UTC</th></tr>"#);
 h.push_str(if enabled(){"<caption>Server API enabled</caption>"}else{"<caption>Server API disabled</caption>"});
 h.push_str(&crate::rows(c,"SELECT CAST(k.id AS TEXT),c.name,k.label,k.scope,CASE WHEN revoked_at IS NOT NULL THEN 'Revoked' WHEN expires_at<=CAST(strftime('%s','now') AS INTEGER) THEN 'Expired' ELSE 'Active' END,datetime(expires_at,'unixepoch') FROM broker_api_keys k JOIN companies c ON c.id=k.company_id ORDER BY k.id DESC LIMIT 200").map_err(err)?.join(""));
 h.push_str("</table></div><h3>Credential scope denials</h3><p>Authenticated credentials used for the wrong scope, grouped by UTC day. Last 30 days; invalid tokens and quota denials are not stored.</p><div class='tablewrap'><table><tr><th>UTC day</th><th>Credential ID</th><th>Requested scope</th><th>Denials</th></tr>");
 h.push_str(&crate::rows(c,"SELECT date(day*86400,'unixepoch'),CAST(key_id AS TEXT),requested_scope,CAST(denials AS TEXT) FROM broker_api_scope_denials WHERE day BETWEEN CAST(strftime('%s','now') AS INTEGER)/86400-29 AND CAST(strftime('%s','now') AS INTEGER)/86400 ORDER BY day DESC,key_id LIMIT 300").map_err(err)?.join(""));
 h.push_str(r#"</table></div><h3>Incoming API staffing requests</h3><p>Review and explicitly convert accepted requests to internal jobs. No automatic hiring or publication.</p><form method="post" action="/broker-api-review"><label>Request ID <input name="id" type="number" min="1" required></label><label>Status <select name="status"><option>Under review</option><option>Accepted</option><option>Declined</option></select></label><label>Review note <input name="note" maxlength="1000" required></label><button>Save review</button></form><form method="post" action="/broker-api-convert"><label>Accepted request ID <input name="id" type="number" min="1" required></label><button>Create internal job</button></form><div class="tablewrap"><table><tr><th>ID</th><th>Company</th><th>External reference</th><th>Title</th><th>State / model</th><th>Openings</th><th>Requirements</th><th>Status</th><th>Review note</th><th>Job</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(r.id AS TEXT),c.name,r.external_ref,r.title,r.state||' / '||r.model,CAST(r.openings AS TEXT),r.description,r.status,r.review_note,COALESCE(CAST(r.job_id AS TEXT),'') FROM broker_api_requests r JOIN companies c ON c.id=r.company_id ORDER BY r.id DESC LIMIT 200").map_err(err)?.join(""));
 h.push_str("</table></div></section>");developer::render_admin(c,h)
}

#[cfg(test)]mod tests{
 use super::*;
 fn db()->Connection{
 let c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();init(&c).unwrap();
 c.execute_batch("INSERT INTO companies(id,name,kind) VALUES(1,'A','Broker'),(2,'B','Broker');").unwrap();c
 }
 #[test]fn auth_scope_expiry_and_rate(){
 let mut c=db();let hash=digest(&format!("ns1_{}","a".repeat(64))).unwrap();
 c.execute("INSERT INTO broker_api_keys(id,company_id,label,digest,scope,issued_at,expires_at) VALUES(1,1,'Test',?1,'jobs:read',1,5000)",params![&hash[..]]).unwrap();
 assert!(matches!(authenticate(&mut c,&hash,"requests:write",100),Err((StatusCode::FORBIDDEN,_))));
 assert_eq!(c.query_row("SELECT denials FROM broker_api_scope_denials WHERE key_id=1",[],|r|r.get::<_,i64>(0)).unwrap(),1);
 for _ in 0..59{assert!(authenticate(&mut c,&hash,"jobs:read",100).is_ok())}
 assert!(matches!(authenticate(&mut c,&hash,"jobs:read",100),Err((StatusCode::TOO_MANY_REQUESTS,_))));
 assert!(authenticate(&mut c,&hash,"jobs:read",120).is_ok());
 assert!(authenticate(&mut c,&hash,"jobs:read",5000).is_err());
 c.execute("UPDATE broker_api_keys SET revoked_at=121",[]).unwrap();
 assert!(authenticate(&mut c,&hash,"jobs:read",122).is_err());
 }
 #[test]fn idempotent_and_company_scoped(){
 let mut c=db();c.execute_batch("INSERT INTO broker_api_keys(id,company_id,label,digest,scope,issued_at,expires_at) VALUES(1,1,'A',randomblob(32),'requests:write',1,5000),(2,2,'B',randomblob(32),'requests:write',1,5000);").unwrap();
 let mut f=Intake{external_ref:"REQ-1".into(),title:"Technician".into(),state:"GA".into(),model:"W-2".into(),openings:2,description:"Synthetic request".into()};
 let a=Principal{key:1,company:1};let b=Principal{key:2,company:2};
 assert!(matches!(submit(&mut c,&a,&f),Ok((StatusCode::CREATED,_))));
 assert!(matches!(submit(&mut c,&a,&f),Ok((StatusCode::OK,_))));
 assert!(matches!(submit(&mut c,&b,&f),Ok((StatusCode::CREATED,_))));
 f.openings=3;
 assert!(matches!(submit(&mut c,&a,&f),Err((StatusCode::CONFLICT,_))));
 assert_eq!(c.query_row("SELECT COUNT(*) FROM broker_api_requests",[],|r|r.get::<_,i64>(0)).unwrap(),2);
 }
}
