use axum::{extract::{State,Request,Form},http::{StatusCode,Method,HeaderMap,header},middleware::Next,response::{Response,IntoResponse,Redirect,Html}};
use rand::{RngCore,rngs::OsRng};
use std::{collections::HashMap,sync::{Arc,Mutex},time::{Instant,Duration}};
use serde::Deserialize;
#[derive(Clone)]
pub struct Auth{hash:Arc<String>,sessions:Arc<Mutex<HashMap<String,Instant>>>,attempts:Arc<Mutex<Vec<Instant>>>}
impl Auth {
 pub fn load()->Result<Self,Box<dyn std::error::Error>>{
 let dir=std::env::var("CREDENTIALS_DIRECTORY")?;
 let raw=std::fs::read_to_string(std::path::Path::new(&dir).join("admin"))?;
 let hash=raw.lines().find_map(|l|l.strip_prefix("admin:")).filter(|h|h.starts_with("$2")).ok_or("Missing admin bcrypt credential")?.to_string();
 Ok(Self{hash:Arc::new(hash),sessions:Arc::new(Mutex::new(HashMap::new())),attempts:Arc::new(Mutex::new(Vec::new()))})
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
pub async fn guard(State(a):State<Auth>,req:Request,next:Next)->Response{
 let path=req.uri().path();let method=req.method();
 if method==Method::POST&&!same_origin(req.headers()){return finish(StatusCode::FORBIDDEN.into_response())}
 let public=matches!(path,"/login"|"/assets/brand/icon.svg"|"/assets/brand/logo-light.svg"|"/assets/brand/logo-dark.svg"|"/favicon.ico");
 let authorized=token(req.headers()).map(|t|{let mut sessions=a.sessions.lock().unwrap();sessions.retain(|_,until|*until>Instant::now());sessions.contains_key(&t)}).unwrap_or(false);
 if !public&&!authorized{return finish(if method==Method::GET||method==Method::HEAD{Redirect::to("/login").into_response()}else{StatusCode::UNAUTHORIZED.into_response()})}
 finish(next.run(req).await)
}
pub async fn login_page()->Response{page("")}
#[derive(Deserialize)]pub struct Login{username:String,password:String}
pub async fn login(State(a):State<Auth>,headers:HeaderMap,Form(f):Form<Login>)->Response{
 {let mut attempts=a.attempts.lock().unwrap();let now=Instant::now();attempts.retain(|t|now.duration_since(*t)<Duration::from_secs(60));if attempts.len()>=10{return (StatusCode::TOO_MANY_REQUESTS,"Too many sign-in attempts. Try again in one minute.").into_response()}attempts.push(now);}
 if f.password.len()>72||f.username.len()>128{return page("Invalid username or password.")}
 let hash=a.hash.clone();let ok=tokio::task::spawn_blocking(move||{let valid=bcrypt::verify(f.password,&hash).unwrap_or(false);valid&&f.username=="admin"}).await.unwrap_or(false);
 if !ok{return page("Invalid username or password.")}
 let mut bytes=[0u8;32];if OsRng.try_fill_bytes(&mut bytes).is_err(){return StatusCode::SERVICE_UNAVAILABLE.into_response()}
 let t=bytes.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join("");
 {let mut sessions=a.sessions.lock().unwrap();sessions.retain(|_,until|*until>Instant::now());if let Some(old)=token(&headers){sessions.remove(&old);}if sessions.len()>=1024{return StatusCode::SERVICE_UNAVAILABLE.into_response()}sessions.insert(t.clone(),Instant::now()+TTL);}
 let mut r=Redirect::to("/").into_response();r.headers_mut().insert(header::SET_COOKIE,format!("{COOKIE}={t}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800").parse().unwrap());r
}
pub async fn logout(State(a):State<Auth>,headers:HeaderMap)->Response{
 if let Some(t)=token(&headers){a.sessions.lock().unwrap().remove(&t);}
 let mut r=Redirect::to("/login").into_response();r.headers_mut().insert(header::SET_COOKIE,header::HeaderValue::from_static("__Host-novastaff=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"));r
}
#[cfg(test)]mod tests{use super::*;#[test]fn origin_check(){let mut h=HeaderMap::new();h.insert(header::HOST,"192.168.0.53:8443".parse().unwrap());h.insert(header::ORIGIN,"https://192.168.0.53:8443".parse().unwrap());assert!(same_origin(&h));h.insert(header::ORIGIN,"https://other.example".parse().unwrap());assert!(!same_origin(&h));}}
