use rusqlite::Connection;
use crate::{Db,Err,bad,escape};
use axum::{extract::State,response::Html};
use std::{fs,time::Instant,sync::OnceLock};
static START:OnceLock<Instant>=OnceLock::new();
pub fn init(){let _=START.set(Instant::now());}
fn mem_value(s:&str,name:&str)->Option<u64>{
 let line=s.lines().find(|l|l.split_once(':').map(|(k,_)|k==name).unwrap_or(false))?;
 let mut words=line.split_once(':')?.1.split_whitespace();
 let n=words.next()?.parse::<u64>().ok()?;
 if words.next()?!="kB"{return None}n.checked_mul(1024)
}
fn mib(v:u64)->String{format!("{:.1} MiB",v as f64/1048576.0)}
fn row(h:&mut String,label:&str,value:&str){h.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>",escape(label),escape(value)));}
fn scalar(c:&Connection,sql:&str)->String{
 c.query_row(sql,[],|r|r.get::<_,i64>(0)).map(|n|n.to_string()).unwrap_or_else(|_|"Unavailable".into())
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="system-health" class="workspace"><div class="eyebrow">SYSTEM ADMINISTRATION</div><h2>System health</h2><p>Read-only local diagnostics. Values are sampled when the dashboard loads. This page does not test public access or external services.</p><p><a href="/system-health/details">Refresh diagnostics</a></p>"#);
 details(c,h);
 h.push_str("</section>");Ok(())
}
fn details(c:&Connection,h:&mut String){
 h.push_str("<div class='tablewrap'><table><thead><tr><th>Component</th><th>Current reading</th></tr></thead><tbody>");
 row(h,"Application version",env!("CARGO_PKG_VERSION"));
 row(h,"Application uptime",&START.get().map(|s|format!("{} seconds",s.elapsed().as_secs())).unwrap_or_else(||"Unavailable".into()));
 let db=c.query_row("SELECT 1",[],|r|r.get::<_,i64>(0)).map(|n|n==1).unwrap_or(false);
 row(h,"Database query",if db{"Responding"}else{"Unavailable"});
 row(h,"Database page count",&scalar(c,"PRAGMA page_count"));
 row(h,"SQLite foreign keys",&match c.query_row("PRAGMA foreign_keys",[],|r|r.get::<_,i64>(0)){Ok(1)=>"Enabled",Ok(0)=>"Disabled",_=>"Unavailable"});
 row(h,"Database file size",&fs::metadata("novastaff.db").map(|m|mib(m.len())).unwrap_or_else(|_|"Unavailable".into()));
 let status=fs::read_to_string("/proc/self/status").ok();
 row(h,"Application resident memory",&status.as_deref().and_then(|s|mem_value(s,"VmRSS")).map(mib).unwrap_or_else(||"Unavailable".into()));
 row(h,"Available logical CPUs",&std::thread::available_parallelism().map(|n|n.get().to_string()).unwrap_or_else(|_|"Unavailable".into()));
 row(h,"Pending email deliveries",&scalar(c,"SELECT COUNT(*) FROM email_outbox WHERE status='Pending'"));
 row(h,"Failed email deliveries",&scalar(c,"SELECT COUNT(*) FROM email_outbox WHERE status='Failed'"));
 row(h,"In-flight email deliveries",&scalar(c,"SELECT COUNT(*) FROM email_outbox WHERE status='Sending'"));
 row(h,"Public HTTPS / Nginx / Cloudflare","Not checked");
 row(h,"SMTP connectivity","Not checked");
 row(h,"Backup timer and archive integrity","Not checked");
 h.push_str("</tbody></table></div>");
}
pub async fn standalone(State(db):State<Db>)->Result<Html<String>,Err>{
 let c=db.lock().map_err(|_|bad())?;
 let mut h=String::from(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>System health | NovaStaff</title><style>body{font:15px system-ui;background:#f5f7fa;color:#182536;margin:24px}main{max-width:900px;margin:auto;background:white;padding:24px;border-radius:12px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:12px;border-bottom:1px solid #dfe5ed}a{color:#176d69}.tablewrap{overflow:auto}</style></head><body><main><h1>System health</h1><p><a href="/#system-health">Back to workspace</a> · <a href="/system-health/details">Refresh</a></p>"#);
 details(&c,&mut h);h.push_str("</main></body></html>");Ok(Html(h))
}
#[cfg(test)]mod tests{use super::*;#[test]fn memory_parsing(){assert_eq!(mem_value("VmRSS:\t2048 kB\n","VmRSS"),Some(2097152));assert_eq!(mem_value("VmRSS: x kB","VmRSS"),None);assert_eq!(mem_value("VmRSS: 2 MB","VmRSS"),None);}}
