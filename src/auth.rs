use axum::{extract::{State,Request,Form},http::{StatusCode,Method,HeaderMap,header},middleware::Next,response::{Response,IntoResponse,Redirect,Html}};
use rand::{RngCore,rngs::OsRng};
use std::{collections::HashMap,sync::{Arc,Mutex},time::{Instant,Duration}};
use serde::Deserialize;
#[derive(Clone)]
pub struct Auth{hash:Arc<String>,sessions:Arc<Mutex<HashMap<String,Session>>>,attempts:Arc<Mutex<Vec<Instant>>>,db:crate::Db,master:Arc<[u8;32]>,enrollment:Arc<Mutex<HashMap<String,([u8;20],Instant)>>>,challenges:Arc<Mutex<HashMap<String,Challenge>>>}
#[derive(Clone)]struct Session{username:String,until:Instant,credential_version:String,mfa_enabled:bool}

#[derive(Clone)]struct Challenge{username:String,credential_version:String,until:Instant,attempts:u8}

impl Auth {
 pub fn load(db:crate::Db,master:[u8;32])->Result<Self,Box<dyn std::error::Error>>{
 let dir=std::env::var("CREDENTIALS_DIRECTORY")?;
 let raw=std::fs::read_to_string(std::path::Path::new(&dir).join("admin"))?;
 let hash=raw.lines().find_map(|l|l.strip_prefix("admin:")).filter(|h|h.starts_with("$2")).ok_or("Missing admin bcrypt credential")?.to_string();
 Ok(Self{hash:Arc::new(hash),sessions:Arc::new(Mutex::new(HashMap::new())),attempts:Arc::new(Mutex::new(Vec::new())),db,master:Arc::new(master),enrollment:Arc::new(Mutex::new(HashMap::new())),challenges:Arc::new(Mutex::new(HashMap::new()))})
 }
}
const COOKIE:&str="__Host-novastaff";
const TTL:Duration=Duration::from_secs(8*3600);
const CHALLENGE_COOKIE:&str="__Host-novastaff-mfa";
const CHALLENGE_TTL:Duration=Duration::from_secs(300);
fn cookie_token(h:&HeaderMap,name:&str)->Option<String>{
 let v=h.get(header::COOKIE)?.to_str().ok()?;
 let mut matches=v.split(';').filter_map(|s|s.trim().split_once('=').filter(|(key,_)|*key==name).map(|(_,value)|value));
 let t=matches.next()?;if matches.next().is_some()||t.len()!=64||!t.bytes().all(|b|b.is_ascii_hexdigit()){return None}Some(t.to_owned())
}
fn token(h:&HeaderMap)->Option<String>{cookie_token(h,COOKIE)}
fn random_token()->Option<String>{
 let mut bytes=[0u8;32];OsRng.try_fill_bytes(&mut bytes).ok()?;
 Some(bytes.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(""))
}
fn set_cookie(r:&mut Response,name:&str,value:&str,age:u32){
 r.headers_mut().append(header::SET_COOKIE,format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={age}").parse().unwrap());
}
fn clear_challenge(a:&Auth,h:&HeaderMap){
 if let Some(t)=cookie_token(h,CHALLENGE_COOKIE){a.challenges.lock().unwrap().remove(&t);}
}
fn rate_limit(a:&Auth)->bool{
 let mut attempts=a.attempts.lock().unwrap();let now=Instant::now();
 attempts.retain(|t|now.duration_since(*t)<Duration::from_secs(60));
 if attempts.len()>=10{return false}attempts.push(now);true
}
fn same_origin(h:&HeaderMap)->bool{
 let host=h.get(header::HOST).and_then(|v|v.to_str().ok());
 let origin=h.get(header::ORIGIN).and_then(|v|v.to_str().ok());
 match (host,origin){(Some(host),Some(origin))=>origin==format!("https://{host}"),_=>false}
}
fn login_screen(error:&str,mfa:bool)->Response{
 let (heading,intro,form)=if mfa{
 ("Verify your sign-in","Enter your authenticator code or a single-use recovery code.",r#"<form method="post" action="/login"><input type="hidden" name="step" value="verify"><label for="code">Authenticator or recovery code</label><input id="code" name="code" autocomplete="one-time-code" maxlength="32" autocapitalize="off" spellcheck="false" required autofocus><button type="submit">Verify and sign in</button></form><form method="post" action="/login"><input type="hidden" name="step" value="cancel"><button class="secondary" type="submit">Back to sign in</button></form>"#)
 }else{
 ("Welcome back","Sign in to your NovaStaff workspace.",r#"<form method="post" action="/login"><label for="username">Username</label><input id="username" name="username" autocomplete="username" required maxlength="128" autofocus><label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="72"><button type="submit">Sign in</button></form>"#)
 };
 Html(include_str!("login.html").replace("{{HEADING}}",heading).replace("{{INTRO}}",intro).replace("{{ERROR}}",error).replace("{{FORM}}",form)).into_response()
}
fn page(error:&str)->Response{login_screen(error,false)}
fn finish(mut r:Response)->Response{r.headers_mut().insert(header::CACHE_CONTROL,header::HeaderValue::from_static("no-store"));r.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS,header::HeaderValue::from_static("nosniff"));r.headers_mut().insert(header::X_FRAME_OPTIONS,header::HeaderValue::from_static("DENY"));r}
pub async fn guard(State(a):State<Auth>,mut req:Request,next:Next)->Response{
 let path=req.uri().path();let method=req.method();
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
   if company_portal{if path=="/"{return finish(Redirect::to("/company-portal").into_response())}if !matches!(path,"/company-portal"|"/signing"|"/signing/document"|"/signing/accept"|"/signing/decline"|"/signing/receipt"|"/company-portal/developer"|"/company-portal/developer/openapi.json"|"/company-portal/request"|"/company-portal/time-review"|"/company-portal/interview"|"/company-portal/invoice"|"/portal/notifications/read"|"/portal/notifications/read-all"|"/logout"|"/password"|"/mfa"){return finish(StatusCode::FORBIDDEN.into_response())}req.extensions_mut().insert(crate::portal::Principal(actor.username.clone()));return finish(next.run(req).await)}
   if portal{if path=="/"{return finish(Redirect::to("/portal").into_response())}if !matches!(path,"/portal"|"/signing"|"/signing/document"|"/signing/accept"|"/signing/decline"|"/signing/receipt"|"/portal/profile"|"/portal/apply"|"/portal/time"|"/portal/calendar"|"/portal/notifications/read"|"/portal/notifications/read-all"|"/logout"|"/password"|"/mfa"){return finish(StatusCode::FORBIDDEN.into_response())}req.extensions_mut().insert(crate::portal::Principal(actor.username.clone()));return finish(next.run(req).await)}
  }
 }
 if !public&&authorized&&path!="/logout"&&path!="/password"&&path!="/mfa"&&role.as_deref()!=Some("Administrator"){
  let allowed=match role.as_deref(){Some("Recruiter")=>matches!(path,"/staff/recruitment"|"/companies"|"/jobs"|"/candidates"|"/submissions"|"/stage"|"/companyprofiles"|"/candidateprofiles"|"/jobdetails"),Some("Finance")=>matches!(path,"/staff/finance"|"/invoicedrafts"|"/issueinvoice"|"/invoicepayment"|"/invoice-print"|"/expenses"|"/laborcost"),_=>false};
  if path=="/"{return finish(Redirect::to(if role.as_deref()==Some("Recruiter"){"/staff/recruitment"}else{"/staff/finance"}).into_response())}
  let granted=session.as_ref().map(|s|a.db.lock().map(|c|crate::groups::allowed(&c,&s.username,path)).unwrap_or(false)).unwrap_or(false);
  if !allowed&&!granted{return finish(StatusCode::FORBIDDEN.into_response())}
 }
 if !public&&!authorized{return finish(if method==Method::GET||method==Method::HEAD{Redirect::to("/login").into_response()}else{StatusCode::UNAUTHORIZED.into_response()})}
 if !public&&role.as_deref()==Some("Administrator"){if let Some(actor)=session{req.extensions_mut().insert(crate::admin_settings::AdminActor(actor.username));}}
 finish(next.run(req).await)
}
pub async fn login_page(State(a):State<Auth>,headers:HeaderMap)->Response{
 let pending=cookie_token(&headers,CHALLENGE_COOKIE).and_then(|t|{let mut c=a.challenges.lock().ok()?;c.retain(|_,v|v.until>Instant::now());c.get(&t).cloned()}).is_some();
 login_screen("",pending)
}
#[derive(Deserialize)]pub struct Login{#[serde(default)] step:String,#[serde(default)] username:String,#[serde(default)] password:String,#[serde(default)] code:String}
fn session_response(a:&Auth,headers:&HeaderMap,username:String,credential_version:String,mfa_enabled:bool)->Response{
 let Some(t)=random_token() else{return StatusCode::SERVICE_UNAVAILABLE.into_response()};
 {let mut sessions=a.sessions.lock().unwrap();sessions.retain(|_,s|s.until>Instant::now());if let Some(old)=token(headers){sessions.remove(&old);}if sessions.len()>=1024{return StatusCode::SERVICE_UNAVAILABLE.into_response()}sessions.insert(t.clone(),Session{username,until:Instant::now()+TTL,credential_version,mfa_enabled});}
 let mut r=Redirect::to("/").into_response();set_cookie(&mut r,COOKIE,&t,28800);set_cookie(&mut r,CHALLENGE_COOKIE,"",0);r
}
fn restart_login(a:&Auth,headers:&HeaderMap,message:&str)->Response{
 clear_challenge(a,headers);
 let mut r=page(message);set_cookie(&mut r,CHALLENGE_COOKIE,"",0);r
}
fn verify_challenge(a:&Auth,headers:&HeaderMap,code:&str)->Response{
 let Some(t)=cookie_token(headers,CHALLENGE_COOKIE) else{return restart_login(a,headers,"Sign in again to continue.")};
 let mut challenges=a.challenges.lock().unwrap();
 challenges.retain(|_,v|v.until>Instant::now());
 let Some(challenge)=challenges.get_mut(&t) else{drop(challenges);return restart_login(a,headers,"Your verification session expired. Sign in again.")};
 // Keep the challenge locked until code consumption and removal, preventing concurrent reuse.
 let c=match a.db.lock(){Ok(c)=>c,Err(_)=>return StatusCode::SERVICE_UNAVAILABLE.into_response()};
 let current=c.query_row("SELECT EXISTS(SELECT 1 FROM staff_users u JOIN staff_mfa m ON m.username=u.username WHERE u.username=?1 AND u.enabled=1 AND u.password_hash=?2)",rusqlite::params![challenge.username,challenge.credential_version],|r|r.get::<_,bool>(0));
 match current{Ok(true)=>{},Ok(false)=>{challenges.remove(&t);drop(challenges);return restart_login(a,headers,"Account settings changed. Sign in again.")},Err(_)=>return StatusCode::SERVICE_UNAVAILABLE.into_response()}
 let valid=code.len()<=32&&match crate::mfa::consume(&c,&challenge.username,code,&a.master){Ok(v)=>v,Err(_)=>return StatusCode::SERVICE_UNAVAILABLE.into_response()};
 if !valid{
  challenge.attempts+=1;
  if challenge.attempts>=5{challenges.remove(&t);drop(challenges);return restart_login(a,headers,"Too many incorrect codes. Sign in again.")}
  return login_screen("Invalid or already used code. Try again.",true)
 }
 let verified=challenges.remove(&t).unwrap();
 drop(c);drop(challenges);
 session_response(a,headers,verified.username,verified.credential_version,true)
}
pub async fn login(State(a):State<Auth>,headers:HeaderMap,Form(f):Form<Login>)->Response{
 if f.step=="cancel"{return restart_login(&a,&headers,"")}
 if !rate_limit(&a){return (StatusCode::TOO_MANY_REQUESTS,"Too many sign-in attempts. Try again in one minute.").into_response()}
 if f.step=="verify"{return verify_challenge(&a,&headers,&f.code)}
 if !f.step.is_empty(){return StatusCode::BAD_REQUEST.into_response()}
 if f.password.len()>72||f.username.len()>128{return restart_login(&a,&headers,"Invalid username or password.")}
 clear_challenge(&a,&headers);
 let username=f.username.trim().to_ascii_lowercase();
 let selected=if username=="admin"{Some(a.hash.as_ref().clone())}else{a.db.lock().ok().and_then(|c|c.query_row("SELECT password_hash FROM staff_users WHERE username=?1 AND enabled=1",[&username],|r|r.get::<_,String>(0)).ok())};
 let exists=selected.is_some();let hash=selected.unwrap_or_else(||a.hash.as_ref().clone());
 let credential_version=hash.clone();
 let ok=tokio::task::spawn_blocking(move||bcrypt::verify(f.password,&hash).unwrap_or(false)&&exists).await.unwrap_or(false);
 if !ok{return restart_login(&a,&headers,"Invalid username or password.")}
 let mfa_enabled=if username=="admin"{false}else{
  let c=match a.db.lock(){Ok(c)=>c,Err(_)=>return StatusCode::SERVICE_UNAVAILABLE.into_response()};
  match c.query_row("SELECT EXISTS(SELECT 1 FROM staff_mfa WHERE username=u.username) FROM staff_users u WHERE u.username=?1 AND u.enabled=1 AND u.password_hash=?2",rusqlite::params![username,credential_version],|r|r.get::<_,bool>(0)){
   Ok(v)=>v,Err(rusqlite::Error::QueryReturnedNoRows)=>return page("Invalid username or password."),Err(_)=>return StatusCode::SERVICE_UNAVAILABLE.into_response()
  }
 };
 if !mfa_enabled{return session_response(&a,&headers,username,credential_version,false)}
 let Some(t)=random_token() else{return StatusCode::SERVICE_UNAVAILABLE.into_response()};
 {let mut pending=a.challenges.lock().unwrap();pending.retain(|_,v|v.until>Instant::now());if pending.len()>=1024{return StatusCode::SERVICE_UNAVAILABLE.into_response()}pending.insert(t.clone(),Challenge{username,credential_version,until:Instant::now()+CHALLENGE_TTL,attempts:0});}
 // A password-only challenge is not a workspace session, even if an old session cookie exists.
 if let Some(old)=token(&headers){a.sessions.lock().unwrap().remove(&old);}
 let mut r=Redirect::to("/login").into_response();set_cookie(&mut r,COOKIE,"",0);set_cookie(&mut r,CHALLENGE_COOKIE,&t,300);r
}
pub async fn logout(State(a):State<Auth>,headers:HeaderMap)->Response{
 if let Some(t)=token(&headers){a.sessions.lock().unwrap().remove(&t);}
 clear_challenge(&a,&headers);
 let mut r=Redirect::to("/login").into_response();set_cookie(&mut r,COOKIE,"",0);set_cookie(&mut r,CHALLENGE_COOKIE,"",0);r
}
pub async fn password_page()->Html<&'static str>{Html(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NovaStaff password</title><style>body{font:16px system-ui;max-width:420px;margin:40px auto;padding:24px;background:#f5f7fa;color:#182536}form{display:grid;gap:12px;background:white;padding:24px;border-radius:12px}input,button{font:inherit;padding:12px;border:1px solid #cbd5e1;border-radius:8px}button{background:#27639b;color:white}</style></head><body><img src="/assets/brand/logo-light.svg" width="220" alt="NovaStaff"><h1>Change password</h1><p>The original server admin credential is managed on the server. Named staff can change their passwords here.</p><form method="post" action="/password"><label for="current">Current password</label><input id="current" name="current" type="password" autocomplete="current-password" required maxlength="72"><label for="new">New password</label><input id="new" name="new_password" type="password" autocomplete="new-password" required minlength="12" maxlength="72"><button>Change password and sign out</button></form><p><a href="/">Return to workspace</a></p></body></html>"#)}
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

#[cfg(test)]
mod staged_login_tests {
 use super::*;
 use axum::body::to_bytes;
 use rusqlite::{Connection,params};
 fn auth()->Auth{
  let mut c=Connection::open_in_memory().unwrap();
  crate::init(&c).unwrap();
  crate::mfa::init(&c).unwrap();
  crate::mfa::migrate(&mut c,&[3;32]).unwrap();
  let hash=bcrypt::hash("test-password-long",4).unwrap();
  for name in ["plain","protected"]{c.execute("INSERT INTO staff_users(username,password_hash,role) VALUES(?1,?2,'Administrator')",params![name,hash]).unwrap();}
  c.execute("INSERT INTO staff_mfa(username,secret) VALUES('protected',zeroblob(20))",[]).unwrap();
  crate::mfa::store(&c,"protected",&[9;20],&[3;32]).unwrap();
  c.execute("INSERT INTO mfa_recovery(username,digest) VALUES('protected',?1)",[crate::mfa::recovery_digest("0123456789ABCDEF0123456789ABCDEF")]).unwrap();
  Auth{hash:Arc::new(hash),sessions:Default::default(),attempts:Default::default(),db:Arc::new(Mutex::new(c)),master:Arc::new([3;32]),enrollment:Default::default(),challenges:Default::default()}
 }
 fn password(name:&str)->Login{Login{step:String::new(),username:name.into(),password:"test-password-long".into(),code:String::new()}}
 fn verify(code:&str)->Login{Login{step:"verify".into(),username:String::new(),password:String::new(),code:code.into()}}
 fn cookie(r:&Response,name:&str)->HeaderMap{
  let prefix=format!("{name}=");
  let value=r.headers().get_all(header::SET_COOKIE).iter().find_map(|v|v.to_str().ok()?.split(';').next().filter(|s|s.starts_with(&prefix))).unwrap();
  let mut h=HeaderMap::new();h.insert(header::COOKIE,value.parse().unwrap());h
 }
 async fn body(r:Response)->String{String::from_utf8(to_bytes(r.into_body(),65536).await.unwrap().to_vec()).unwrap()}
 #[tokio::test] async fn ordinary_login_has_no_code_and_creates_session(){
  let a=auth();
  let first=body(login_page(State(a.clone()),HeaderMap::new()).await).await;
  assert!(first.contains("name=\"password\""));assert!(!first.contains("name=\"code\""));
  let r=login(State(a.clone()),HeaderMap::new(),Form(password("plain"))).await;
  assert_eq!(r.headers()[header::LOCATION],"/");
  let t=token(&cookie(&r,COOKIE)).unwrap();
  assert!(!a.sessions.lock().unwrap()[&t].mfa_enabled);
 }
 #[tokio::test] async fn protected_login_requires_second_factor_and_is_single_use(){
  let a=auth();
  let r=login(State(a.clone()),HeaderMap::new(),Form(password("protected"))).await;
  assert_eq!(r.headers()[header::LOCATION],"/login");
  assert!(a.sessions.lock().unwrap().is_empty());
  let h=cookie(&r,CHALLENGE_COOKIE);
  let second=body(login_page(State(a.clone()),h.clone()).await).await;
  assert!(second.contains("name=\"code\""));assert!(!second.contains("name=\"password\""));
  let bad=login(State(a.clone()),h.clone(),Form(verify("bad"))).await;
  assert!(body(bad).await.contains("Invalid or already used code"));assert!(a.sessions.lock().unwrap().is_empty());
  let good=login(State(a.clone()),h.clone(),Form(verify("0123456789ABCDEF0123456789ABCDEF"))).await;
  assert_eq!(good.headers()[header::LOCATION],"/");
  let t=token(&cookie(&good,COOKIE)).unwrap();assert!(a.sessions.lock().unwrap()[&t].mfa_enabled);
  let replay=login(State(a.clone()),h,Form(verify("0123456789ABCDEF0123456789ABCDEF"))).await;
  assert!(body(replay).await.contains("expired"));assert_eq!(a.sessions.lock().unwrap().len(),1);
 }
 #[tokio::test] async fn expired_cancelled_or_disabled_challenge_cannot_sign_in(){
  let a=auth();
  let r=login(State(a.clone()),HeaderMap::new(),Form(password("protected"))).await;
  let h=cookie(&r,CHALLENGE_COOKIE);
  let t=cookie_token(&h,CHALLENGE_COOKIE).unwrap();
  a.challenges.lock().unwrap().get_mut(&t).unwrap().until=Instant::now()-Duration::from_secs(1);
  let r=login(State(a.clone()),h,Form(verify("0123456789ABCDEF0123456789ABCDEF"))).await;
  assert!(body(r).await.contains("expired"));
  let r=login(State(a.clone()),HeaderMap::new(),Form(password("protected"))).await;
  let h=cookie(&r,CHALLENGE_COOKIE);
  a.db.lock().unwrap().execute("UPDATE staff_users SET enabled=0 WHERE username='protected'",[]).unwrap();
  let r=login(State(a.clone()),h,Form(verify("0123456789ABCDEF0123456789ABCDEF"))).await;
  assert!(body(r).await.contains("Account settings changed"));assert!(a.sessions.lock().unwrap().is_empty());
 }
 #[tokio::test] async fn invalid_password_and_forged_challenge_never_authenticate(){
  let a=auth();let mut f=password("protected");f.password="wrong".into();
  let r=login(State(a.clone()),HeaderMap::new(),Form(f)).await;
  assert!(body(r).await.contains("Invalid username or password"));assert!(a.challenges.lock().unwrap().is_empty());
  let r=login(State(a.clone()),HeaderMap::new(),Form(verify("0123456789ABCDEF0123456789ABCDEF"))).await;
  assert!(body(r).await.contains("Sign in again"));assert!(a.sessions.lock().unwrap().is_empty());
 }
}
