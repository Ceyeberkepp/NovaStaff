use rusqlite::Connection;
use crate::{Err,escape};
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
 h.push_str(r#"<section id="system-health" class="workspace"><div class="eyebrow">SYSTEM ADMINISTRATION</div><h2>System health</h2><p>Read-only local diagnostics. Values are sampled when the dashboard loads. This page does not test public access or external services.</p><form method="get" action="/#system-health"><button type="submit">Refresh diagnostics</button></form>"#);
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
 row(h,"Main database file size (excluding WAL)",&fs::metadata("novastaff.db").map(|m|mib(m.len())).unwrap_or_else(|_|"Unavailable".into()));
 let status=fs::read_to_string("/proc/self/status").ok();
 row(h,"Application resident memory",&status.as_deref().and_then(|s|mem_value(s,"VmRSS")).map(mib).unwrap_or_else(||"Unavailable".into()));
 row(h,"Available logical CPUs",&std::thread::available_parallelism().map(|n|n.get().to_string()).unwrap_or_else(|_|"Unavailable".into()));
 row(h,"Pending email deliveries",&scalar(c,"SELECT COUNT(*) FROM email_outbox WHERE status='Pending'"));
 row(h,"Failed email deliveries",&scalar(c,"SELECT COUNT(*) FROM email_outbox WHERE status='Failed'"));
 row(h,"In-flight email deliveries",&scalar(c,"SELECT COUNT(*) FROM email_outbox WHERE status='Sending'"));
 row(h,"Webhook queue records",&scalar(c,"SELECT COUNT(*) FROM webhook_queue"));
 row(h,"Public HTTPS / Nginx / Cloudflare","Not checked");
 row(h,"SMTP connectivity","Not checked");
 row(h,"Backup timer and archive integrity","Not checked");
 h.push_str("</tbody></table></div>");
}
#[cfg(test)]mod tests{use super::*;#[test]fn memory_parsing(){assert_eq!(mem_value("VmRSS:\t2048 kB\n","VmRSS"),Some(2097152));assert_eq!(mem_value("VmRSS: x kB","VmRSS"),None);assert_eq!(mem_value("VmRSS: 2 MB","VmRSS"),None);}}

#[cfg(test)]
mod diagnostics_tests {
 use super::*;
 #[test] fn empty_database_reports_truthful_statuses() {
  let c=Connection::open_in_memory().unwrap();let mut h=String::new();
  render(&c,&mut h).unwrap();
  assert!(h.contains("Database query</th><td>Responding"));
  assert!(h.contains("Pending email deliveries</th><td>Unavailable"));
  assert!(h.contains("SMTP connectivity</th><td>Not checked"));
 }
}
