//! Native typed-name electronic signature evidence; not a PDF certificate signature.
use axum::{extract::{State,Extension,Query,Form},http::{StatusCode,header,HeaderValue},response::{Html,Redirect,IntoResponse,Response}};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde::Deserialize;
use sha2::{Sha256,Digest};
use hmac::{Hmac,Mac};
use std::sync::OnceLock;
use crate::{Db,Err,bad,err,escape,portal::Principal};

static MASTER:OnceLock<[u8;32]>=OnceLock::new();
const CONSENT:&str="novastaff-esign-v1: I consent to electronic records and intend my typed name to sign this exact document.";
pub fn configure(master:&[u8;32])->Result<(),Box<dyn std::error::Error>>{
 MASTER.set(*master).map_err(|_|"Signature master already configured")?;Ok(())
}
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS native_signature_requests(
 id INTEGER PRIMARY KEY, document_id INTEGER NOT NULL REFERENCES documents(id),
 signer TEXT NOT NULL REFERENCES staff_users(username), document_sha256 TEXT NOT NULL,
 issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 state TEXT NOT NULL DEFAULT 'Pending' CHECK(state IN ('Pending','Signed','Declined','Revoked','Expired')),
 resolved_at INTEGER);
 CREATE UNIQUE INDEX IF NOT EXISTS native_signature_active ON native_signature_requests(document_id,signer) WHERE state IN ('Pending','Signed');
 CREATE TABLE IF NOT EXISTS native_signature_receipts(
 request_id INTEGER PRIMARY KEY REFERENCES native_signature_requests(id),
 document_id INTEGER NOT NULL REFERENCES documents(id), signer TEXT NOT NULL,
 typed_name TEXT NOT NULL, document_sha256 TEXT NOT NULL, consent TEXT NOT NULL,
 signed_at INTEGER NOT NULL, seal TEXT NOT NULL CHECK(length(seal)=64));
 CREATE TABLE IF NOT EXISTS native_signature_stepup(username TEXT PRIMARY KEY REFERENCES staff_users(username),window INTEGER NOT NULL,count INTEGER NOT NULL CHECK(count BETWEEN 1 AND 5));
 CREATE TRIGGER IF NOT EXISTS native_receipt_no_update BEFORE UPDATE ON native_signature_receipts BEGIN SELECT RAISE(ABORT,'Signature receipt is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS native_receipt_no_delete BEFORE DELETE ON native_signature_receipts BEGIN SELECT RAISE(ABORT,'Signature receipt is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS native_signed_document_no_update BEFORE UPDATE ON documents WHEN EXISTS(SELECT 1 FROM native_signature_receipts WHERE document_id=OLD.id) BEGIN SELECT RAISE(ABORT,'Signed document is immutable'); END;
 CREATE TRIGGER IF NOT EXISTS native_signed_document_no_delete BEFORE DELETE ON documents WHEN EXISTS(SELECT 1 FROM native_signature_receipts WHERE document_id=OLD.id) BEGIN SELECT RAISE(ABORT,'Signed document is immutable'); END;")
}
fn enabled()->bool{std::env::var("NOVASTAFF_NATIVE_SIGNATURES").ok().as_deref()==Some("1")}
fn now()->i64{chrono::Utc::now().timestamp()}
fn digest(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
fn missing()->Err{(StatusCode::NOT_FOUND,"Signing request not available".into())}
fn eligible(c:&Connection,doc:i64,user:&str)->rusqlite::Result<bool>{
 c.query_row("SELECT EXISTS(SELECT 1 FROM documents d JOIN staff_users u ON u.username=?2 AND u.enabled=1
 JOIN staff_mfa m ON m.username=u.username WHERE d.id=?1 AND NOT EXISTS(SELECT 1 FROM mfa_reenroll WHERE username=u.username)
 AND ((d.candidate_id IS NOT NULL AND EXISTS(SELECT 1 FROM portal_accounts p WHERE p.username=u.username AND p.candidate_id=d.candidate_id) AND NOT EXISTS(SELECT 1 FROM company_portal_accounts p WHERE p.username=u.username)) OR
 (d.contract_id IS NOT NULL AND EXISTS(SELECT 1 FROM company_portal_accounts p JOIN contracts k ON k.company_id=p.company_id WHERE p.username=u.username AND k.id=d.contract_id) AND NOT EXISTS(SELECT 1 FROM portal_accounts p WHERE p.username=u.username))))",params![doc,user],|r|r.get(0))
}
fn document(c:&Connection,id:i64)->rusqlite::Result<(Vec<u8>,String)>{
 crate::documents::read(c,id,false).map_err(|_|rusqlite::Error::InvalidQuery)
}
fn seal(master:&[u8;32],id:i64,doc:i64,user:&str,name:&str,hash:&str,consent:&str,ts:i64)->Option<String>{
 let mut m=<Hmac<Sha256> as Mac>::new_from_slice(master).ok()?;
 m.update(b"novastaff/native-signature-receipt/v1\0");
 m.update(&id.to_be_bytes());m.update(&doc.to_be_bytes());m.update(&ts.to_be_bytes());
 for field in [user,name,hash,consent]{m.update(&(field.len() as u64).to_be_bytes());m.update(field.as_bytes());}
 Some(m.finalize().into_bytes().iter().map(|b|format!("{b:02x}")).collect())
}
#[derive(Deserialize)]pub struct Issue{document_id:i64,signer:String}
fn issue(c:&mut Connection,doc:i64,user:&str,ts:i64)->rusqlite::Result<bool>{
 if doc<=0||ts<=0||ts>i64::MAX-604800{return Ok(false)}
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
 if !eligible(&tx,doc,user)?{return Ok(false)}
 let(bytes,hash)=document(&tx,doc)?;
 if digest(&bytes)!=hash{return Ok(false)}
 tx.execute("UPDATE native_signature_requests SET state='Expired',resolved_at=?3 WHERE document_id=?1 AND signer=?2 AND state='Pending' AND expires_at<=?3",params![doc,user,ts])?;
 let n=tx.execute("INSERT OR IGNORE INTO native_signature_requests(document_id,signer,document_sha256,issued_at,expires_at) VALUES(?1,?2,?3,?4,?5)",params![doc,user,hash,ts,ts+604800])?;
 tx.commit()?;Ok(n==1)
}
pub async fn issue_form(State(db):State<Db>,Form(f):Form<Issue>)->Result<Redirect,Err>{
 if !enabled(){return Err((StatusCode::SERVICE_UNAVAILABLE,"Native signing preview is disabled".into()))}
 let mut c=db.lock().map_err(|_|bad())?;
 if !issue(&mut c,f.document_id,&f.signer,now()).map_err(err)?{return Err(bad())}
 Ok(Redirect::to("/#native-signatures"))
}
#[derive(Deserialize)]pub struct Id{id:i64}
pub async fn revoke(State(db):State<Db>,Form(f):Form<Id>)->Result<Redirect,Err>{
 let c=db.lock().map_err(|_|bad())?;
 if c.execute("UPDATE native_signature_requests SET state='Revoked',resolved_at=?2 WHERE id=?1 AND state='Pending'",params![f.id,now()]).map_err(err)?!=1{return Err(bad())}
 Ok(Redirect::to("/#native-signatures"))
}
struct Assigned{doc:i64,hash:String,state:String,expires:i64}
fn assigned(c:&Connection,id:i64,user:&str,ts:i64)->Result<Assigned,Err>{
 let p=c.query_row("SELECT document_id,document_sha256,state,expires_at FROM native_signature_requests WHERE id=?1 AND signer=?2",params![id,user],|r|Ok(Assigned{doc:r.get(0)?,hash:r.get(1)?,state:r.get(2)?,expires:r.get(3)?})).optional().map_err(err)?.ok_or_else(missing)?;
 if !eligible(c,p.doc,user).map_err(err)?||!(p.state=="Signed"||(p.state=="Pending"&&p.expires>ts)){return Err(missing())}
 Ok(p)
}
fn checked(c:&Connection,p:&Assigned)->Result<Vec<u8>,Err>{
 let(bytes,hash)=document(c,p.doc).map_err(err)?;
 if hash!=p.hash||digest(&bytes)!=p.hash{return Err((StatusCode::CONFLICT,"Document integrity check failed".into()))}
 Ok(bytes)
}
pub async fn download(State(db):State<Db>,Extension(actor):Extension<Principal>,Query(f):Query<Id>)->Result<Response,Err>{
 let c=db.lock().map_err(|_|bad())?;let p=assigned(&c,f.id,&actor.0,now())?;
 let bytes=checked(&c,&p)?;
 Ok(([(header::CONTENT_TYPE,HeaderValue::from_static("application/octet-stream")),(header::CONTENT_DISPOSITION,HeaderValue::from_static("attachment; filename=novastaff-signing-document.pdf")),(header::CACHE_CONTROL,HeaderValue::from_static("no-store")),(header::X_CONTENT_TYPE_OPTIONS,HeaderValue::from_static("nosniff"))],bytes).into_response())
}
fn attempt(c:&Connection,user:&str,ts:i64)->rusqlite::Result<bool>{
 let window=ts/900;
 let n=c.execute("INSERT INTO native_signature_stepup(username,window,count) VALUES(?1,?2,1) ON CONFLICT(username) DO UPDATE SET count=CASE WHEN excluded.window>window THEN 1 ELSE count+1 END,window=MAX(window,excluded.window) WHERE excluded.window>window OR count<5",params![user,window])?;
 Ok(n==1)
}
#[derive(Deserialize)]pub struct Accept{id:i64,typed_name:String,consent:String,code:String}
pub async fn accept(State(db):State<Db>,Extension(actor):Extension<Principal>,Form(f):Form<Accept>)->Result<Redirect,Err>{
 if !enabled(){return Err((StatusCode::SERVICE_UNAVAILABLE,"Native signing preview is disabled".into()))}
 let name=f.typed_name.trim();
 if !crate::valid(name,200)||name.chars().any(char::is_control)||f.consent!="yes"||f.code.len()!=6||!f.code.bytes().all(|b|b.is_ascii_digit()){return Err(bad())}
 let master=MASTER.get().ok_or_else(bad)?;let mut c=db.lock().map_err(|_|bad())?;
 let ts=now();let p=assigned(&c,f.id,&actor.0,ts)?;
 if p.state!="Pending"{return Err(bad())}
 if !attempt(&c,&actor.0,ts).map_err(err)?{return Err((StatusCode::TOO_MANY_REQUESTS,"Signing authentication limit reached; try later".into()))}
 let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
 let ts=now();let p=assigned(&tx,f.id,&actor.0,ts)?;
 if p.state!="Pending"{return Err(bad())}
 checked(&tx,&p)?;
 if !crate::mfa::consume(&tx,&actor.0,&f.code,master).map_err(err)?{return Err((StatusCode::FORBIDDEN,"Fresh authenticator code required".into()))}
 let signature=seal(master,f.id,p.doc,&actor.0,name,&p.hash,CONSENT,ts).ok_or_else(bad)?;
 if tx.execute("UPDATE native_signature_requests SET state='Signed',resolved_at=?3 WHERE id=?1 AND signer=?2 AND state='Pending' AND expires_at>?3",params![f.id,actor.0,ts]).map_err(err)?!=1{return Err(bad())}
 tx.execute("INSERT INTO native_signature_receipts(request_id,document_id,signer,typed_name,document_sha256,consent,signed_at,seal) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![f.id,p.doc,actor.0,name,p.hash,CONSENT,ts,signature]).map_err(err)?;
 tx.commit().map_err(err)?;Ok(Redirect::to("/signing"))
}
pub async fn decline(State(db):State<Db>,Extension(actor):Extension<Principal>,Form(f):Form<Id>)->Result<Redirect,Err>{
 let mut c=db.lock().map_err(|_|bad())?;let ts=now();let tx=c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(err)?;
 let p=assigned(&tx,f.id,&actor.0,ts)?;if p.state!="Pending"{return Err(bad())}
 if tx.execute("UPDATE native_signature_requests SET state='Declined',resolved_at=?3 WHERE id=?1 AND signer=?2 AND state='Pending' AND expires_at>?3",params![f.id,actor.0,ts]).map_err(err)?!=1{return Err(bad())}
 tx.commit().map_err(err)?;Ok(Redirect::to("/signing"))
}
fn receipt(c:&Connection,id:i64)->Result<Response,Err>{
 let(doc,user,name,hash,consent,ts,stored):(i64,String,String,String,String,i64,String)=c.query_row("SELECT document_id,signer,typed_name,document_sha256,consent,signed_at,seal FROM native_signature_receipts WHERE request_id=?1",params![id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional().map_err(err)?.ok_or_else(missing)?;
 let(bytes,actual)=document(c,doc).map_err(err)?;
 if actual!=hash||digest(&bytes)!=hash||seal(MASTER.get().ok_or_else(bad)?,id,doc,&user,&name,&hash,&consent,ts).as_deref()!=Some(stored.as_str()){return Err((StatusCode::CONFLICT,"Receipt integrity check failed".into()))}
 let text=format!("NovaStaff electronic signature evidence\nRequest: {id}\nDocument: {doc}\nAccount: {user}\nTyped name: {name}\nSHA-256: {hash}\nConsent: {consent}\nSigned UTC epoch: {ts}\nServer HMAC: {stored}\n");
 Ok(([(header::CONTENT_TYPE,"text/plain; charset=utf-8"),(header::CONTENT_DISPOSITION,"attachment; filename=novastaff-signature-receipt.txt")],text).into_response())
}
pub async fn signer_receipt(State(db):State<Db>,Extension(actor):Extension<Principal>,Query(f):Query<Id>)->Result<Response,Err>{
 let c=db.lock().map_err(|_|bad())?;let p=assigned(&c,f.id,&actor.0,now())?;if p.state!="Signed"{return Err(missing())}receipt(&c,f.id)
}
pub async fn admin_receipt(State(db):State<Db>,Query(f):Query<Id>)->Result<Response,Err>{let c=db.lock().map_err(|_|bad())?;receipt(&c,f.id)}

pub async fn home(State(db):State<Db>,Extension(actor):Extension<Principal>)->Result<Html<String>,Err>{
 let c=db.lock().map_err(|_|bad())?;
 let mut q=c.prepare("SELECT r.id,r.document_id,d.title,r.document_sha256,r.state,r.expires_at FROM native_signature_requests r JOIN documents d ON d.id=r.document_id WHERE r.signer=?1 ORDER BY r.id DESC LIMIT 100").map_err(err)?;
 let rows=q.query_map(params![actor.0],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,i64>(5)?))).map_err(err)?;
 let mut h=String::from(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NovaStaff signing</title><style>body{font:15px system-ui;max-width:880px;margin:30px auto;padding:20px;background:#f5f7fa;color:#182536}section{background:white;padding:22px;margin:18px 0;border-radius:12px}input,button{font:inherit;padding:9px}label{display:block;margin:12px 0}button{background:#176d69;color:white;border:0;border-radius:6px}code{overflow-wrap:anywhere}</style></head><body><img src="/assets/brand/logo-light.svg" width="220" alt="NovaStaff"><p><a href="/">Back to portal</a></p><h1>My signing requests</h1><p>Download and review the exact document before signing. You may decline instead. A fresh authenticator code is required; wait for the next code if your login code was just used.</p>"#);
 for row in rows{let(id,doc,title,hash,state,expires)=row.map_err(err)?;if !eligible(&c,doc,&actor.0).map_err(err)?{continue}let pending=state=="Pending"&&expires>now();let display=if state=="Pending"&&!pending{"Expired"}else{&state};
 h.push_str(&format!("<section><h2>{}</h2><p>Request #{id} · {}</p><p>SHA-256: <code>{}</code></p>",escape(&title),escape(display),escape(&hash)));
 if pending||state=="Signed"{h.push_str(&format!("<p><a href='/signing/document?id={id}'>Download document</a></p>"));}
 if pending&&enabled(){h.push_str(&format!("<form method='post' action='/signing/accept'><input type='hidden' name='id' value='{id}'><label>Type your name <input name='typed_name' maxlength='200' required></label><label><input type='checkbox' name='consent' value='yes' required> I consent to electronic records and intend my typed name to sign this exact document.</label><label>Fresh authenticator code <input name='code' inputmode='numeric' maxlength='6' minlength='6' required autocomplete='one-time-code'></label><button>Sign document</button></form><form method='post' action='/signing/decline'><input type='hidden' name='id' value='{id}'><button>Decline</button></form>"));}
 if state=="Signed"{h.push_str(&format!("<a href='/signing/receipt?id={id}'>Download receipt</a>"));}
 h.push_str("</section>");}
 h.push_str("</body></html>");Ok(Html(h))
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="native-signatures" class="workspace"><h2>Native signature requests</h2><p>Assign an exact document to its linked candidate/worker or company portal account. Requests expire after seven days. Typed-name consent and a fresh authenticator code generate a separate integrity-sealed receipt. This does not modify the PDF or automatically execute a contract.</p><form method="post" action="/native-signature-issue"><label>Document ID <input name="document_id" type="number" min="1" required></label><label>Signer portal username <input name="signer" maxlength="64" required></label><button>Request signature</button></form><form method="post" action="/native-signature-revoke"><label>Pending request ID <input name="id" type="number" min="1" required></label><button>Revoke request</button></form><div class="tablewrap"><table><tr><th>Request</th><th>Document</th><th>Signer</th><th>State</th><th>Expires UTC</th><th>Receipt</th></tr>"#);
 h.push_str(if enabled(){"<p>Native signing preview enabled.</p>"}else{"<p>Native signing preview disabled by server configuration.</p>"});
 let mut q=c.prepare("SELECT id,document_id,signer,CASE WHEN state='Pending' AND expires_at<=CAST(strftime('%s','now') AS INTEGER) THEN 'Expired' ELSE state END,datetime(expires_at,'unixepoch') FROM native_signature_requests ORDER BY id DESC LIMIT 200").map_err(err)?;
 let rows=q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?))).map_err(err)?;
 for row in rows{let(id,doc,user,state,expires)=row.map_err(err)?;h.push_str(&format!("<tr><td>{id}</td><td>{doc}</td><td>{}</td><td>{}</td><td>{}</td><td>",escape(&user),escape(&state),escape(&expires)));if state=="Signed"{h.push_str(&format!("<a href='/native-signature-receipt?id={id}'>Download</a>"));}h.push_str("</td></tr>");}
 h.push_str("</table></div></section>");Ok(())
}
#[cfg(test)]mod tests{use super::*;
 #[test]fn seal_binds_document_and_consent(){let key=[7;32];let a=seal(&key,1,2,"user","Name","hash",CONSENT,123).unwrap();assert_ne!(a,seal(&key,1,3,"user","Name","hash",CONSENT,123).unwrap());assert_ne!(a,seal(&key,1,2,"user","Name","hash","different",123).unwrap());}
}

#[cfg(test)]mod vault_tests{use super::*;#[test]fn encrypted_document_signing_binding(){
 let mut c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();crate::documents::init(&c).unwrap();crate::mfa::init(&c).unwrap();crate::portal::init(&c).unwrap();crate::company_portal::init(&c).unwrap();init(&c).unwrap();
 c.execute_batch("INSERT INTO candidates(id,name,skills) VALUES(1,'Fixture','');INSERT INTO staff_users(username,password_hash,role) VALUES('fixture','unused','Recruiter');INSERT INTO portal_accounts(username,candidate_id,kind) VALUES('fixture',1,'Candidate');INSERT INTO staff_mfa(username,secret) VALUES('fixture',zeroblob(20));").unwrap();
 let bytes=b"%PDF-1.7\n%%EOF\n";let hash=digest(bytes);
 c.execute("INSERT INTO documents(id,candidate_id,title,filename,sha256,content) VALUES(1,1,'Fixture','f.pdf',?1,?2)",params![hash,bytes.as_slice()]).unwrap();
 crate::documents::migrate(&mut c,&[7;32]).unwrap();
 assert!(issue(&mut c,1,"fixture",100).unwrap());
 let p=assigned(&c,1,"fixture",101).unwrap();assert_eq!(checked(&c,&p).unwrap(),bytes);
 assert!(assigned(&c,1,"other",101).is_err());
 c.execute("UPDATE document_sealed SET ciphertext=zeroblob(length(ciphertext)) WHERE document_id=1",[]).unwrap();assert!(checked(&c,&p).is_err());
}}
