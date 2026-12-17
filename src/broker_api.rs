use axum::{extract::{State,Json},http::{HeaderMap,StatusCode,header},response::{IntoResponse,Response}};
use rusqlite::{Connection,params};
use serde::{Deserialize,Serialize};
use sha2::{Sha256,Digest};
use crate::Db;
#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub struct Intake{reference:String,title:String,state:String,model:String,description:String,openings:i64}
#[derive(Serialize)]struct Receipt{id:i64,status:String}
fn hash(token:&str)->String{format!("{:x}",Sha256::digest(token.as_bytes()))}
fn bearer(h:&HeaderMap)->Option<&str>{
 if h.contains_key(header::COOKIE)||h.contains_key(header::ORIGIN)||h.get_all(header::AUTHORIZATION).iter().count()!=1{return None}
 let t=h.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")?;
 if t.len()!=64||!t.bytes().all(|b|b.is_ascii_hexdigit()){return None}Some(t)
}
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS broker_api_keys(id INTEGER PRIMARY KEY,company_id INTEGER NOT NULL REFERENCES companies(id),token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),label TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),expires_at TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,last_used_at TEXT); CREATE TABLE IF NOT EXISTS broker_api_usage(key_id INTEGER PRIMARY KEY REFERENCES broker_api_keys(id),minute INTEGER NOT NULL,count INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS broker_api_scopes(key_id INTEGER NOT NULL REFERENCES broker_api_keys(id),scope TEXT NOT NULL CHECK(scope IN ('requisitions.read','requisitions.write')),PRIMARY KEY(key_id,scope)); CREATE TABLE IF NOT EXISTS broker_api_audit(id INTEGER PRIMARY KEY,key_id INTEGER NOT NULL REFERENCES broker_api_keys(id),operation TEXT NOT NULL,decision TEXT NOT NULL CHECK(decision IN ('Authorized','Scope denied','Quota denied')),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP); CREATE INDEX IF NOT EXISTS broker_api_audit_key_idx ON broker_api_audit(key_id,id);")
}
fn failure(status:StatusCode,msg:&'static str)->Response{(status,Json(serde_json::json!({"error":msg}))).into_response()}
fn authorize(c:&mut Connection,headers:&HeaderMap,scope:&str,operation:&str)->Result<i64,Response>{
 let Some(token)=bearer(headers) else{return Err(failure(StatusCode::UNAUTHORIZED,"Bearer credential required"))};
 let tx=match c.transaction(){Ok(t)=>t,Err(_)=>return Err(failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable"))};
 let (key,company):(i64,i64)=match tx.query_row("SELECT k.id,k.company_id FROM broker_api_keys k JOIN companies c ON c.id=k.company_id WHERE k.token_hash=?1 AND k.enabled=1 AND k.expires_at>CURRENT_TIMESTAMP AND c.kind='Broker'",params![hash(token)],|r|Ok((r.get(0)?,r.get(1)?))){Ok(v)=>v,Err(rusqlite::Error::QueryReturnedNoRows)=>return Err(failure(StatusCode::UNAUTHORIZED,"Invalid or expired credential")),Err(_)=>return Err(failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable"))};
 let granted:bool=match tx.query_row("SELECT EXISTS(SELECT 1 FROM broker_api_scopes WHERE key_id=?1 AND scope=?2)",params![key,scope],|r|r.get(0)){Ok(v)=>v,Err(_)=>return Err(failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable"))};
 if !granted{if tx.execute("INSERT INTO broker_api_audit(key_id,operation,decision) VALUES(?1,?2,'Scope denied')",params![key,operation]).is_err()||tx.commit().is_err(){return Err(failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable"))}return Err(failure(StatusCode::FORBIDDEN,"Credential lacks required scope"))}
 let minute=chrono::Utc::now().timestamp()/60;
 let usage=tx.execute("INSERT INTO broker_api_usage(key_id,minute,count) VALUES(?1,?2,1) ON CONFLICT(key_id) DO UPDATE SET count=CASE WHEN minute=excluded.minute THEN count+1 ELSE 1 END,minute=excluded.minute WHERE minute!=excluded.minute OR count<60",params![key,minute]);
 match usage{Ok(0)=>{return Err(failure(StatusCode::TOO_MANY_REQUESTS,"Rate limit exceeded"))},Ok(1)=>{},_=>return Err(failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable"))}
 if tx.execute("UPDATE broker_api_keys SET last_used_at=CURRENT_TIMESTAMP WHERE id=?1",params![key]).is_err(){return Err(failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable"))}
 if tx.execute("INSERT INTO broker_api_audit(key_id,operation,decision) VALUES(?1,?2,'Authorized')",params![key,operation]).is_err(){return Err(failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable"))}
 if tx.commit().is_err(){return Err(failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable"))}
 Ok(company)
}
fn valid_intake(f:&Intake)->bool{!(!crate::valid(&f.reference,200)||!crate::valid(&f.title,200)||!crate::valid(&f.description,10000)||!matches!(f.state.as_str(),"GA"|"TN"|"AL"|"FL")||!matches!(f.model.as_str(),"W-2"|"1099"|"C2C"|"Direct hire")||!(1..=10000).contains(&f.openings))}
pub async fn intake(State(db):State<Db>,headers:HeaderMap,Json(f):Json<Intake>)->Response{
 let mut c=match db.lock(){Ok(c)=>c,Err(_)=>return failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable")};
 let company=match authorize(&mut c,&headers,"requisitions.write","requisition.create"){Ok(v)=>v,Err(e)=>return e};
 if !valid_intake(&f){return failure(StatusCode::BAD_REQUEST,"Invalid requisition")}
 let inserted=c.execute("INSERT INTO broker_imports(company_id,external_ref,title,state,model,description,openings) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(company_id,external_ref) DO NOTHING",params![company,f.reference.trim(),f.title.trim(),f.state,f.model,f.description.trim(),f.openings]);
 match inserted{Ok(1)=>(StatusCode::CREATED,Json(Receipt{id:c.last_insert_rowid(),status:"Pending".into()})).into_response(),Ok(0)=>failure(StatusCode::CONFLICT,"External reference already staged"),_=>failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable")}
}
#[cfg(test)]mod tests{use super::*;#[test]fn credentials(){let mut h=HeaderMap::new();let t="a".repeat(64);h.insert(header::AUTHORIZATION,format!("Bearer {t}").parse().unwrap());assert_eq!(bearer(&h),Some(t.as_str()));h.insert(header::COOKIE,"session=x".parse().unwrap());assert!(bearer(&h).is_none());assert_eq!(hash("abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}}

#[derive(Deserialize)]pub struct Issue{company_id:i64,label:String,days:i64,scope:String}
#[derive(Deserialize)]pub struct Revoke{id:i64}
pub fn render(c:&Connection,h:&mut String)->Result<(),crate::Err>{
 h.push_str(r#"<section id="api-management" class="workspace"><div class="eyebrow">SYSTEM ADMINISTRATION</div><h2>Native API management</h2><p>Broker intake credentials are scoped to one broker and expire. Store issued secrets securely; they are displayed only once.</p><form method="post" action="/api-keys/issue"><label>Broker company ID <input name="company_id" type="number" min="1" required></label><label>Label <input name="label" maxlength="100" required></label><label>Lifetime in days <input name="days" type="number" min="1" max="90" value="30" required></label><label>Permission <select name="scope"><option value="read">Read only</option><option value="write">Write only</option><option value="both">Read and write</option></select></label><button>Issue key</button></form><div class="tablewrap"><table><tr><th>ID</th><th>Broker</th><th>Label</th><th>Scopes</th><th>Enabled</th><th>Expires UTC</th><th>Last used UTC</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(k.id AS TEXT),c.name,k.label,COALESCE((SELECT group_concat(scope,', ') FROM broker_api_scopes WHERE key_id=k.id),'None - reissue'),CASE WHEN k.enabled=1 THEN 'Yes' ELSE 'No' END,k.expires_at,COALESCE(k.last_used_at,'Never') FROM broker_api_keys k JOIN companies c ON c.id=k.company_id ORDER BY k.id DESC").map_err(crate::err)?.join(""));
 h.push_str(r#"</table></div><form method="post" action="/api-keys/revoke"><label>Key ID <input name="id" type="number" min="1" required></label><button>Revoke key</button></form><h3>API authorization activity</h3><p>Shows accepted authorization and scope denial, not final request outcomes. Invalid credentials and quota denials are not persisted.</p><div class="tablewrap"><table><tr><th>Key ID</th><th>Operation</th><th>Decision</th><th>UTC</th></tr>"#);h.push_str(&crate::rows(c,"SELECT CAST(key_id AS TEXT),operation,decision,created_at FROM broker_api_audit ORDER BY id DESC LIMIT 200").map_err(crate::err)?.join(""));h.push_str("</table></div></section>");Ok(())
}
pub async fn issue(State(db):State<Db>,axum::Form(f):axum::Form<Issue>)->Result<axum::response::Html<String>,crate::Err>{
 use rand::{rngs::OsRng,RngCore};
 if f.company_id<=0||!crate::valid(&f.label,100)||!(1..=90).contains(&f.days)||!matches!(f.scope.as_str(),"read"|"write"|"both"){return Err(crate::bad())}
 let mut bytes=[0u8;32];OsRng.try_fill_bytes(&mut bytes).map_err(|_|(StatusCode::SERVICE_UNAVAILABLE,"Unavailable".into()))?;
 let token=bytes.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("");
 let mut c=db.lock().map_err(|_|crate::bad())?;let tx=c.transaction().map_err(crate::err)?;
 if tx.execute("INSERT INTO broker_api_keys(company_id,token_hash,label,expires_at) SELECT id,?2,?3,datetime('now',?4) FROM companies WHERE id=?1 AND kind='Broker'",params![f.company_id,hash(&token),f.label.trim(),format!("+{} days",f.days)]).map_err(crate::err)?!=1{return Err(crate::bad())}
 let id=tx.last_insert_rowid();for scope in ["requisitions.read","requisitions.write"]{if f.scope=="both"||(f.scope=="read"&&scope=="requisitions.read")||(f.scope=="write"&&scope=="requisitions.write"){tx.execute("INSERT INTO broker_api_scopes(key_id,scope) VALUES(?1,?2)",params![id,scope]).map_err(crate::err)?;}}tx.commit().map_err(crate::err)?;
 Ok(axum::response::Html(format!("<!doctype html><html><head><meta charset='utf-8'><title>API key</title></head><body><h1>Copy API key now</h1><p>This secret will not be shown again.</p><pre>{token}</pre><a href='/#api-management'>Return to API management</a></body></html>")))
}
pub async fn revoke(State(db):State<Db>,axum::Form(f):axum::Form<Revoke>)->Result<axum::response::Redirect,crate::Err>{
 let c=db.lock().map_err(|_|crate::bad())?;
 if c.execute("UPDATE broker_api_keys SET enabled=0 WHERE id=?1 AND enabled=1",params![f.id]).map_err(crate::err)?!=1{return Err(crate::bad())}
 Ok(axum::response::Redirect::to("/#api-management"))
}

#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub struct Page{#[serde(default)]after:i64,#[serde(default="default_limit")]limit:i64}
fn default_limit()->i64{50}
#[derive(Serialize)]struct Requisition{id:i64,reference:String,title:String,state:String,model:String,openings:i64,status:String,created_at:String,reviewed_at:Option<String>}
fn record(r:&rusqlite::Row<'_>)->rusqlite::Result<Requisition>{Ok(Requisition{id:r.get(0)?,reference:r.get(1)?,title:r.get(2)?,state:r.get(3)?,model:r.get(4)?,openings:r.get(5)?,status:r.get(6)?,created_at:r.get(7)?,reviewed_at:r.get(8)?})}
pub async fn list(State(db):State<Db>,headers:HeaderMap,axum::extract::Query(p):axum::extract::Query<Page>)->Response{
 let mut c=match db.lock(){Ok(c)=>c,Err(_)=>return failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable")};
 let company=match authorize(&mut c,&headers,"requisitions.read","requisition.list"){Ok(v)=>v,Err(e)=>return e};
 if p.after<0||!(1..=100).contains(&p.limit){return failure(StatusCode::BAD_REQUEST,"Invalid pagination")}
 let result=(||->rusqlite::Result<Vec<Requisition>>{
 let mut q=c.prepare("SELECT id,external_ref,title,state,model,openings,status,created_at,reviewed_at FROM broker_imports WHERE company_id=?1 AND id>?2 ORDER BY id LIMIT ?3")?;
 let rows=q.query_map(params![company,p.after,p.limit+1],record)?;
 rows.collect()
 })();
 match result{Ok(mut items)=>{let more=items.len()>p.limit as usize;if more{items.pop();}let next=if more{items.last().map(|x|x.id)}else{None};Json(serde_json::json!({"items":items,"next_after":next})).into_response()},Err(_)=>failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable")}
}
pub async fn status(State(db):State<Db>,headers:HeaderMap,axum::extract::Path(id):axum::extract::Path<i64>)->Response{
 let mut c=match db.lock(){Ok(c)=>c,Err(_)=>return failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable")};
 let company=match authorize(&mut c,&headers,"requisitions.read","requisition.get"){Ok(v)=>v,Err(e)=>return e};
 match c.query_row("SELECT id,external_ref,title,state,model,openings,status,created_at,reviewed_at FROM broker_imports WHERE company_id=?1 AND id=?2",params![company,id],record){
 Ok(item)=>Json(item).into_response(),Err(rusqlite::Error::QueryReturnedNoRows)=>failure(StatusCode::NOT_FOUND,"Requisition not found"),Err(_)=>failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable")}
}

#[derive(Deserialize)]#[serde(deny_unknown_fields)]
pub struct Batch{items:Vec<Intake>}
fn insert_batch(c:&mut Connection,company:i64,items:&[Intake])->Result<Vec<Receipt>,(StatusCode,&'static str)>{
 if items.is_empty()||items.len()>25{return Err((StatusCode::BAD_REQUEST,"Batch must contain 1 to 25 requisitions"))}
 let mut refs=std::collections::HashSet::new();
 for f in items{
  if !valid_intake(f){return Err((StatusCode::BAD_REQUEST,"Invalid requisition in batch"))}
  if !refs.insert(f.reference.trim()){return Err((StatusCode::CONFLICT,"Duplicate reference in batch"))}
 }
 let unavailable=(StatusCode::SERVICE_UNAVAILABLE,"Unavailable");
 let tx=c.transaction().map_err(|_|unavailable)?;
 let mut receipts=Vec::with_capacity(items.len());
 for f in items{
  let n=tx.execute("INSERT INTO broker_imports(company_id,external_ref,title,state,model,description,openings) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(company_id,external_ref) DO NOTHING",params![company,f.reference.trim(),f.title.trim(),f.state,f.model,f.description.trim(),f.openings]).map_err(|_|unavailable)?;
  if n!=1{return Err((StatusCode::CONFLICT,"External reference already staged; entire batch rejected"))}
  receipts.push(Receipt{id:tx.last_insert_rowid(),status:"Pending".into()});
 }
 tx.commit().map_err(|_|unavailable)?;Ok(receipts)
}
pub async fn bulk(State(db):State<Db>,headers:HeaderMap,Json(f):Json<Batch>)->Response{
 let mut c=match db.lock(){Ok(c)=>c,Err(_)=>return failure(StatusCode::SERVICE_UNAVAILABLE,"Unavailable")};
 let company=match authorize(&mut c,&headers,"requisitions.write","requisition.bulk"){Ok(v)=>v,Err(e)=>return e};
 match insert_batch(&mut c,company,&f.items){
 Ok(items)=>(StatusCode::CREATED,Json(serde_json::json!({"items":items}))).into_response(),
 Err((status,msg))=>failure(status,msg)}
}
#[cfg(test)]mod batch_tests{use super::*;
 fn item(reference:&str)->Intake{Intake{reference:reference.into(),title:"Test".into(),state:"GA".into(),model:"W-2".into(),description:"Test description".into(),openings:1}}
 #[test]fn atomic_batch(){
 let mut c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();crate::broker_imports::init(&c).unwrap();
 c.execute("INSERT INTO companies(id,name,kind) VALUES(1,'A','Broker'),(2,'B','Broker')",[]).unwrap();
 assert!(insert_batch(&mut c,1,&[item("old")]).is_ok());
 assert!(insert_batch(&mut c,1,&[item("new"),item("old")]).is_err());
 assert_eq!(c.query_row("SELECT COUNT(*) FROM broker_imports",[],|r|r.get::<_,i64>(0)).unwrap(),1);
 assert!(insert_batch(&mut c,2,&[item("old")]).is_ok());
 assert!(insert_batch(&mut c,1,&[item("dupe"),item(" dupe ")]).is_err());
 assert!(insert_batch(&mut c,1,&[]).is_err());
 }
}
