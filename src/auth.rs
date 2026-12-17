use axum::{extract::{State,Request,Form},http::{StatusCode,Method,HeaderMap,header},middleware::Next,response::{Response,IntoResponse,Redirect,Html}};
use rand::{RngCore,rngs::OsRng};
use std::{collections::HashMap,sync::{Arc,Mutex},time::{Instant,Duration}};
use serde::Deserialize;
#[derive(Clone)]
pub struct Auth{hash:Arc<String>,sessions:Arc<Mutex<HashMap<String,Session>>>,attempts:Arc<Mutex<Vec<Instant>>>,db:crate::Db,master:Arc<[u8;32]>,enrollment:Arc<Mutex<HashMap<String,([u8;20],Instant)>>>}
#[derive(Clone)]struct Session{username:String,until:Instant,credential_version:String,mfa_enabled:bool}

impl Auth {
 pub fn load(db:crate::Db,master:[u8;32])->Result<Self,Box<dyn std::error::Error>>{
 let dir=std::env::var("CREDENTIALS_DIRECTORY")?;
 let raw=std::fs::read_to_string(std::path::Path::new(&dir).join("admin"))?;
 let hash=raw.lines().find_map(|l|l.strip_prefix("admin:")).filter(|h|h.starts_with("$2")).ok_or("Missing admin bcrypt credential")?.to_string();
 Ok(Self{hash:Arc::new(hash),sessions:Arc::new(Mutex::new(HashMap::new())),attempts:Arc::new(Mutex::new(Vec::new())),db,master:Arc::new(master),enrollment:Arc::new(Mutex::new(HashMap::new()))})
 }
}
const COOKIE:&str="__Host-novastaff";
const TTL:Duration=Duration::from_secs(8*3600);
fn token(h:&HeaderMap)->Option<String>{
 let v=h.get(header::COOKIE)?.to_str().ok()?;
 let mut matches=v.split(';').filter_map(|s|s.trim().strip_prefix("__Host-novastaff="));
 let t=matches.next()?;if matches.next().is_some()||t.len()!=64||!t.bytes().all(|b|b.is_ascii_hexdigit()){return None}Some(t.to_owned())
}
fn same_origin(h:&HeaderMap)->bool{
 let host=h.get(header::HOST).and_then(|v|v.to_str().ok());
 let origin=h.get(header::ORIGIN).and_then(|v|v.to_str().ok());
 match (host,origin){(Some(host),Some(origin))=>origin==format!("https://{host}"),_=>false}
}
fn page(error:&str)->Response{Html(include_str!("login.html").replace("{{ERROR}}",error)).into_response()}
fn finish(mut r:Response)->Response{r.headers_mut().insert(header::CACHE_CONTROL,header::HeaderValue::from_static("no-store"));r.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS,header::HeaderValue::from_static("nosniff"));r.headers_mut().insert(header::X_FRAME_OPTIONS,header::HeaderValue::from_static("DENY"));r}
pub async fn guard(State(a):State<Auth>,mut req:Request,next:Next)->Response{
 let path=req.uri().path();let method=req.method();
 // This exact machine endpoint authenticates its own bearer token; browser routes retain origin and session checks.
 let broker_detail=path.strip_prefix("/api/v1/broker/requisitions/").map(|v|!v.is_empty()&&v.len()<=19&&v.bytes().all(|b|b.is_ascii_digit())).unwrap_or(false);
 if (path=="/api/v1/broker/requisitions"&&(method==Method::POST||method==Method::GET))||(broker_detail&&method==Method::GET)||(path=="/api/v1/broker/requisitions/bulk"&&method==Method::POST){return finish(next.run(req).await)}
 if method==Method::POST&&!same_origin(req.headers()){return finish(StatusCode::FORBIDDEN.into_response())}
 let public=matches!(path,"/login"|"/assets/brand/icon.svg"|"/assets/brand/logo-light.svg"|"/assets/brand/logo-dark.svg"|"/favicon.ico");
 let session=token(req.headers()).and_then(|t|{let mut sessions=a.sessions.lock().unwrap();sessions.retain(|_,s|s.until>Instant::now());sessions.get(&t).cloned()});
 let role=session.as_ref().and_then(|s|if s.username=="admin"{Some("Administrator".to_string())}else{a.db.lock().ok()?.query_row("SELECT role FROM staff_users WHERE username=?1 AND enabled=1 AND password_hash=?2 AND (EXISTS(SELECT 1 FROM staff_mfa WHERE username=?1))=?3",rusqlite::params![s.username,s.credential_version,s.mfa_enabled],|r|r.get::<_,String>(0)).ok()});
 let authorized=role.is_some();
 if !public&&authorized&&path!="/mfa"&&path!="/logout"{
  let must=session.as_ref().map(|s|s.username!="admin"&&a.db.lock().map(|c|c.query_row("SELECT EXISTS(SELECT 1 FROM mfa_reenroll WHERE username=?1)",[&s.username],|r|r.get::<_,bool>(0)).unwrap_or(true)).unwrap_or(true)).unwrap_or(false);
  if must{return finish(if method==Method::GET||method==Method::HEAD{Redirect::to("/mfa").into_response()}else{StatusCode::FORBIDDEN.into_response()})}
 }
 if !public&&authorized{
  if let Some(ref actor)=session{
   let portal=if actor.username=="admin"{false}else{match a.db.lock().ok().and_then(|c|c.query_row("SELECT EXISTS(SELECT 1 FROM portal_accounts WHERE username=?1)",[&actor.username],|r|r.get::<_,bool>(0)).ok()){Some(v)=>v,None=>return finish(StatusCode::SERVICE_UNAVAILABLE.into_response())}};
   let company_portal=if actor.username=="admin"{false}else{match a.db.lock().ok().and_then(|c|c.query_row("SELECT EXISTS(SELECT 1 FROM company_portal_accounts WHERE username=?1)",[&actor.username],|r|r.get::<_,bool>(0)).ok()){Some(v)=>v,None=>return finish(StatusCode::SERVICE_UNAVAILABLE.into_response())}};
   if portal&&company_portal{return finish(StatusCode::FORBIDDEN.into_response())}
   if company_portal{if path=="/"{return finish(Redirect::to("/company-portal").into_response())}if !matches!(path,"/company-portal"|"/company-portal/request"|"/company-portal/time-review"|"/company-portal/interview"|"/company-portal/invoice"|"/portal/notifications/read"|"/portal/notifications/read-all"|"/logout"|"/password"|"/mfa"){return finish(StatusCode::FORBIDDEN.into_response())}req.extensions_mut().insert(crate::portal::Principal(actor.username.clone()));return finish(next.run(req).await)}
   if portal{if path=="/"{return finish(Redirect::to("/portal").into_response())}if !matches!(path,"/portal"|"/portal/profile"|"/portal/apply"|"/portal/time"|"/portal/calendar"|"/portal/notifications/read"|"/portal/notifications/read-all"|"/logout"|"/password"|"/mfa"){return finish(StatusCode::FORBIDDEN.into_response())}req.extensions_mut().insert(crate::portal::Principal(actor.username.clone()));return finish(next.run(req).await)}
  }
 }
 if !public&&authorized&&path!="/logout"&&path!="/password"&&path!="/mfa"&&role.as_deref()!=Some("Administrator"){
  let allowed=match role.as_deref(){Some("Recruiter")=>matches!(path,"/staff/recruitment"|"/companies"|"/jobs"|"/candidates"|"/submissions"|"/stage"|"/companyprofiles"|"/candidateprofiles"|"/jobdetails"),Some("Finance")=>matches!(path,"/staff/finance"|"/invoicedrafts"|"/issueinvoice"|"/invoicepayment"|"/invoice-print"|"/expenses"|"/laborcost"),_=>false};
  if path=="/"{return finish(Redirect::to(if role.as_deref()==Some("Recruiter"){"/staff/recruitment"}else{"/staff/finance"}).into_response())}
  let granted=session.as_ref().map(|s|a.db.lock().map(|c|crate::groups::allowed(&c,&s.username,path)).unwrap_or(false)).unwrap_or(false);
  if !allowed&&!granted{return finish(StatusCode::FORBIDDEN.into_response())}
 }
 if !public&&!authorized{return finish(if method==Method::GET||method==Method::HEAD{Redirect::to("/login").into_response()}else{StatusCode::UNAUTHORIZED.into_response()})}
 finish(next.run(req).await)
}
pub async fn login_page()->Response{page("")}
#[derive(Deserialize)]pub struct Login{username:String,password:String,#[serde(default)] code:String}
pub async fn login(State(a):State<Auth>,headers:HeaderMap,Form(f):Form<Login>)->Response{
 {let mut attempts=a.attempts.lock().unwrap();let now=Instant::now();attempts.retain(|t|now.duration_since(*t)<Duration::from_secs(60));if attempts.len()>=10{return (StatusCode::TOO_MANY_REQUESTS,"Too many sign-in attempts. Try again in one minute.").into_response()}attempts.push(now);}
 if f.password.len()>72||f.username.len()>128{return page("Invalid username or password.")}
 let username=f.username.trim().to_ascii_lowercase();
 let selected=if username=="admin"{Some(a.hash.as_ref().clone())}else{a.db.lock().ok().and_then(|c|c.query_row("SELECT password_hash FROM staff_users WHERE username=?1 AND enabled=1",[&username],|r|r.get::<_,String>(0)).ok())};
 let exists=selected.is_some();let hash=selected.unwrap_or_else(||a.hash.as_ref().clone());
 let credential_version=hash.clone();
 let ok=tokio::task::spawn_blocking(move||bcrypt::verify(f.password,&hash).unwrap_or(false)&&exists).await.unwrap_or(false);
 if !ok{return page("Invalid username or password.")}
 let mfa_enabled=if username=="admin"{false}else{let c=match a.db.lock(){Ok(c)=>c,Err(_)=>return StatusCode::SERVICE_UNAVAILABLE.into_response()};let enabled=c.query_row("SELECT EXISTS(SELECT 1 FROM staff_mfa WHERE username=?1)",[&username],|r|r.get::<_,bool>(0));match enabled{Ok(true)=>{if !crate::mfa::consume(&c,&username,&f.code,&a.master).unwrap_or(false){return page("Invalid credentials or authenticator code.")}true},Ok(false)=>false,Err(_)=>return StatusCode::SERVICE_UNAVAILABLE.into_response()}};
 let mut bytes=[0u8;32];if OsRng.try_fill_bytes(&mut bytes).is_err(){return StatusCode::SERVICE_UNAVAILABLE.into_response()}
 let t=bytes.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("");
 {let mut sessions=a.sessions.lock().unwrap();sessions.retain(|_,s|s.until>Instant::now());if let Some(old)=token(&headers){sessions.remove(&old);}if sessions.len()>=1024{return StatusCode::SERVICE_UNAVAILABLE.into_response()}sessions.insert(t.clone(),Session{username,until:Instant::now()+TTL,credential_version,mfa_enabled});}
 let mut r=Redirect::to("/").into_response();r.headers_mut().insert(header::SET_COOKIE,format!("{COOKIE}={t}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800").parse().unwrap());r
}
pub async fn logout(State(a):State<Auth>,headers:HeaderMap)->Response{
 if let Some(t)=token(&headers){a.sessions.lock().unwrap().remove(&t);}
 let mut r=Redirect::to("/login").into_response();r.headers_mut().insert(header::SET_COOKIE,header::HeaderValue::from_static("__Host-novastaff=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"));r
}
pub async fn password_page()->Html<&'static str>{Html(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NovaStaff password</title><style>body{font:16px system-ui;max-width:420px;margin:40px auto;padding:24px;background:#f5f7fa;color:#182536}form{display:grid;gap:12px;background:white;padding:24px;border-radius:12px}input,button{font:inherit;padding:12px;border:1px solid #cbd5e1;border-radius:8px}button{background:#176d69;color:white}</style></head><body><img src="/assets/brand/logo-light.svg" width="220" alt="NovaStaff"><h1>Change password</h1><p>The original server admin credential is managed on the server. Named staff can change their passwords here.</p><form method="post" action="/password"><label for="current">Current password</label><input id="current" name="current" type="password" autocomplete="current-password" required maxlength="72"><label for="new">New password</label><input id="new" name="new_password" type="password" autocomplete="new-password" required minlength="12" maxlength="72"><button>Change password and sign out</button></form><p><a href="/">Return to workspace</a></p></body></html>"#)}
#[derive(Deserialize)]pub struct PasswordChange{current:String,new_password:String}
pub async fn change_password(State(a):State<Auth>,headers:HeaderMap,Form(f):Form<PasswordChange>)->Response{
 if f.current.len()>72||!(12..=72).contains(&f.new_password.len()){return (StatusCode::BAD_REQUEST,"Invalid password length").into_response()}
 let session=token(&headers).and_then(|t|a.sessions.lock().ok()?.get(&t).cloned());
 let Some(s)=session else{return StatusCode::UNAUTHORIZED.into_response()};
 if s.username=="admin"{return (StatusCode::FORBIDDEN,"Use the server credential management procedure for the original admin").into_response()}
 {let mut attempts=a.attempts.lock().unwrap();let now=Instant::now();attempts.retain(|t|now.duration_since(*t)<Duration::from_secs(60));if attempts.len()>=10{return StatusCode::TOO_MANY_REQUESTS.into_response()}attempts.push(now);}
 let old=s.credential_version.clone();
 let result=tokio::task::spawn_blocking(move||{if !bcrypt::verify(f.current,&old).unwrap_or(false){return None}bcrypt::hash(f.new_password,12).ok()}).await.ok().flatten();
 let Some(hash)=result else{return (StatusCode::BAD_REQUEST,"Password change failed").into_response()};
 let updated=a.db.lock().ok().and_then(|c|c.execute("UPDATE staff_users SET password_hash=?1 WHERE username=?2 AND enabled=1 AND password_hash=?3",rusqlite::params![hash,s.username,s.credential_version]).ok()).unwrap_or(0);
 if updated!=1{return StatusCode::FORBIDDEN.into_response()}
 a.sessions.lock().unwrap().retain(|_,session|session.username!=s.username);
 logout(State(a),headers).await
}
pub async fn mfa_page(State(a):State<Auth>,headers:HeaderMap)->Response{
 let session=token(&headers).and_then(|t|a.sessions.lock().ok()?.get(&t).cloned());
 let Some(s)=session else{return StatusCode::UNAUTHORIZED.into_response()};
 if s.username=="admin"{return Html("<p>Server administrator MFA is not yet available. Use a named staff administrator account.</p><a href='/'>Return</a>").into_response()}
 if s.mfa_enabled{return Html("<p>Authenticator MFA is enabled.</p><a href='/'>Return</a>").into_response()}
 let Some(key)=crate::mfa::secret() else{return StatusCode::SERVICE_UNAVAILABLE.into_response()};
 let encoded=crate::mfa::base32(&key);
 let Some(qr)=crate::mfa::qr(&s.username,&encoded) else{return StatusCode::SERVICE_UNAVAILABLE.into_response()};
 // Hold an enrollment key only in the current in-memory session.
 if let Some(t)=token(&headers){let mut pending=a.enrollment.lock().unwrap();pending.retain(|_,(_,until)|*until>Instant::now());if pending.len()>=1024{return StatusCode::SERVICE_UNAVAILABLE.into_response()}pending.insert(t,(key,Instant::now()+Duration::from_secs(300)));}
 Html(format!(r#"<!doctype html><html><head><meta charset="utf-8"><title>Authenticator setup</title></head><body><h1>Authenticator setup</h1>{qr}<p>In your authenticator app, add a time-based account named NovaStaff using this key: <strong>{encoded}</strong>. Use six digits and a 30-second interval. This key expires in five minutes if not confirmed.</p><form method="post" action="/mfa"><label>Current password <input type="password" name="password" required maxlength="72"></label><label>Authenticator code <input name="code" inputmode="numeric" maxlength="6" required></label><button>Enable MFA and sign out</button></form><a href="/">Cancel</a></body></html>"#)).into_response()
}
#[derive(Deserialize)]pub struct MfaEnroll{password:String,code:String}
pub async fn mfa_enable(State(a):State<Auth>,headers:HeaderMap,Form(f):Form<MfaEnroll>)->Response{
 if f.password.len()>72{return StatusCode::BAD_REQUEST.into_response()}
 {let mut attempts=a.attempts.lock().unwrap();let now=Instant::now();attempts.retain(|t|now.duration_since(*t)<Duration::from_secs(60));if attempts.len()>=10{return StatusCode::TOO_MANY_REQUESTS.into_response()}attempts.push(now);}
 let Some(t)=token(&headers) else{return StatusCode::UNAUTHORIZED.into_response()};
 let Some(s)=a.sessions.lock().ok().and_then(|v|v.get(&t).cloned()) else{return StatusCode::UNAUTHORIZED.into_response()};
 if s.username=="admin"||s.mfa_enabled{return StatusCode::FORBIDDEN.into_response()}
 let Some((key,until))=a.enrollment.lock().ok().and_then(|mut v|v.remove(&t)) else{return (StatusCode::BAD_REQUEST,"Start enrollment again").into_response()};
 if until<=Instant::now(){return (StatusCode::BAD_REQUEST,"Enrollment expired").into_response()}
 let old=s.credential_version.clone();let ok=tokio::task::spawn_blocking(move||bcrypt::verify(f.password,&old).unwrap_or(false)).await.unwrap_or(false);
 let Some(step)=crate::mfa::verify(&key,&f.code,-1).filter(|_|ok) else{return (StatusCode::BAD_REQUEST,"Enrollment verification failed; start again").into_response()};
 let Some(codes)=crate::mfa::recovery_codes() else{return StatusCode::SERVICE_UNAVAILABLE.into_response()};
 let saved=(||->rusqlite::Result<bool>{
  let mut c=a.db.lock().map_err(|_|rusqlite::Error::InvalidQuery)?;
  let tx=c.transaction()?;
  if tx.execute("INSERT INTO staff_mfa(username,secret,last_step) SELECT username,?1,?2 FROM staff_users WHERE username=?3 AND enabled=1 AND password_hash=?4",rusqlite::params![[0u8;20].as_slice(),step,s.username,s.credential_version])?!=1{return Ok(false)}
  crate::mfa::store(&tx,&s.username,&key,&a.master)?;
  tx.execute("DELETE FROM mfa_reenroll WHERE username=?1",[&s.username])?;
  for code in &codes{tx.execute("INSERT INTO mfa_recovery(username,digest) VALUES(?1,?2)",rusqlite::params![s.username,crate::mfa::recovery_digest(code)])?;}
  tx.commit()?;Ok(true)
 })().unwrap_or(false);
 if !saved{return StatusCode::FORBIDDEN.into_response()}
 a.sessions.lock().unwrap().retain(|_,session|session.username!=s.username);
 let items=codes.iter().map(|code|format!("<li><code>{code}</code></li>")).collect::<Vec<_>>().join("");
 let mut response=Html(format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>MFA recovery codes</title></head><body><h1>MFA enabled</h1><p>Save these eight single-use recovery codes offline. They will not be shown again. Each can replace an authenticator code at sign-in. Do not share them.</p><ul>{items}</ul><p><a href="/login">Sign in again</a></p></body></html>"#)).into_response();
 response.headers_mut().insert(header::SET_COOKIE,header::HeaderValue::from_static("__Host-novastaff=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"));
 response
}
#[derive(Deserialize)]pub struct MfaReset{username:String,password:String,reason:String}
pub async fn mfa_reset(State(a):State<Auth>,headers:HeaderMap,Form(f):Form<MfaReset>)->Response{
 let Some(actor)=token(&headers).and_then(|t|a.sessions.lock().ok()?.get(&t).cloned()) else{return StatusCode::UNAUTHORIZED.into_response()};
 let target=f.username.trim().to_ascii_lowercase();
 if actor.username!="admin"||!crate::staff_name(&target)||f.password.len()>72||!crate::valid(&f.reason,500){return StatusCode::FORBIDDEN.into_response()}
 {let mut attempts=a.attempts.lock().unwrap();let now=Instant::now();attempts.retain(|t|now.duration_since(*t)<Duration::from_secs(60));if attempts.len()>=10{return StatusCode::TOO_MANY_REQUESTS.into_response()}attempts.push(now);}
 let hash=a.hash.clone();if !tokio::task::spawn_blocking(move||bcrypt::verify(f.password,&hash).unwrap_or(false)).await.unwrap_or(false){return StatusCode::FORBIDDEN.into_response()}
 let saved=(||->rusqlite::Result<bool>{
  let mut c=a.db.lock().map_err(|_|rusqlite::Error::InvalidQuery)?;
  let tx=c.transaction()?;
  // Disable the account atomically, so a lost second factor cannot downgrade login to password-only.
  if tx.execute("UPDATE staff_users SET enabled=0 WHERE username=?1 AND EXISTS(SELECT 1 FROM staff_mfa WHERE username=?1)",[&target])?!=1{return Ok(false)}
  tx.execute("DELETE FROM staff_mfa WHERE username=?1",[&target])?;
  tx.execute("INSERT INTO mfa_admin_events(username,action,reason) VALUES(?1,'Reset and disabled',?2)",rusqlite::params![target,f.reason.trim()])?;
  tx.commit()?;Ok(true)
 })().unwrap_or(false);
 if !saved{return (StatusCode::BAD_REQUEST,"MFA reset failed").into_response()}
 a.sessions.lock().unwrap().retain(|_,s|s.username!=target);
 Redirect::to("/#administration").into_response()
}
#[derive(Deserialize)]pub struct MfaRestore{username:String,password:String,new_password:String}
pub async fn mfa_restore(State(a):State<Auth>,headers:HeaderMap,Form(f):Form<MfaRestore>)->Response{
 let Some(actor)=token(&headers).and_then(|t|a.sessions.lock().ok()?.get(&t).cloned()) else{return StatusCode::UNAUTHORIZED.into_response()};
 let target=f.username.trim().to_ascii_lowercase();
 if actor.username!="admin"||!crate::staff_name(&target)||f.password.len()>72||!(12..=72).contains(&f.new_password.len()){return StatusCode::FORBIDDEN.into_response()}
 {let mut attempts=a.attempts.lock().unwrap();let now=Instant::now();attempts.retain(|t|now.duration_since(*t)<Duration::from_secs(60));if attempts.len()>=10{return StatusCode::TOO_MANY_REQUESTS.into_response()}attempts.push(now);}
 let hash=a.hash.clone();let new_hash=tokio::task::spawn_blocking(move||if bcrypt::verify(f.password,&hash).unwrap_or(false){bcrypt::hash(f.new_password,12).ok()}else{None}).await.ok().flatten();
 let Some(new_hash)=new_hash else{return StatusCode::FORBIDDEN.into_response()};
 let saved=(||->rusqlite::Result<bool>{let mut c=a.db.lock().map_err(|_|rusqlite::Error::InvalidQuery)?;let tx=c.transaction()?;
 if tx.execute("UPDATE staff_users SET enabled=1,password_hash=?1 WHERE username=?2 AND enabled=0 AND NOT EXISTS(SELECT 1 FROM staff_mfa WHERE username=?2) AND EXISTS(SELECT 1 FROM mfa_admin_events WHERE username=?2 AND action='Reset and disabled')",rusqlite::params![new_hash,target])?!=1{return Ok(false)}
 tx.execute("INSERT INTO mfa_reenroll(username) VALUES(?1) ON CONFLICT(username) DO NOTHING",[&target])?;
 tx.execute("INSERT INTO mfa_admin_events(username,action,reason) VALUES(?1,'Restore','New password; MFA reenrollment required')",[&target])?;
 tx.commit()?;Ok(true)})().unwrap_or(false);
 if !saved{return (StatusCode::BAD_REQUEST,"Account restoration failed").into_response()}
 a.sessions.lock().unwrap().retain(|_,s|s.username!=target);
 Redirect::to("/#administration").into_response()
}
#[cfg(test)]mod tests{use super::*;#[test]fn origin_check(){let mut h=HeaderMap::new();h.insert(header::HOST,"192.168.0.53:8443".parse().unwrap());h.insert(header::ORIGIN,"https://192.168.0.53:8443".parse().unwrap());assert!(same_origin(&h));h.insert(header::ORIGIN,"https://other.example".parse().unwrap());assert!(!same_origin(&h));}}
