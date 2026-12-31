//! Read-only RFC 6186 / RFC 8314 mail settings recommendations.
//! DNS lookup never opens an SMTP/IMAP connection or reads a credential.
use std::process::Command;
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Candidate {
    pub protocol: &'static str,
    pub host: String,
    pub port: u16,
    pub security: &'static str,
    pub source: &'static str,
    pub auth: &'static str,
    pub priority: u16,
    pub weight: u16,
}
const SERVICES: [(&str,&str,&str);4] = [
    ("_submissions._tcp","SMTP","TLS"),
    ("_submission._tcp","SMTP","STARTTLS"),
    ("_imaps._tcp","IMAP","TLS"),
    ("_imap._tcp","IMAP","STARTTLS"),
];

pub fn domain(raw: &str) -> Option<String> {
    let s=raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.len()>253 || !s.is_ascii() || !s.contains('.') {return None;}
    let mut labels=s.split('.');
    if !labels.clone().all(|x| !x.is_empty() && x.len()<=63 &&
        !x.starts_with('-') && !x.ends_with('-') &&
        x.bytes().all(|b|b.is_ascii_alphanumeric() || b==b'-')) {return None;}
    if !labels.next_back()?.bytes().any(|b|b.is_ascii_alphabetic()) || s.parse::<std::net::IpAddr>().is_ok() {return None;}
    Some(s)
}

fn accepted_port(protocol:&str, security:&str, port:u16) -> bool {
    // The protected NovaStaff SMTP credential supports only these SMTP modes.
    // IMAP is informational only; NovaStaff does not read mailboxes.
    matches!((protocol,security,port),("SMTP","TLS",465)|("SMTP","STARTTLS",587)|
        ("IMAP","TLS",993)|("IMAP","STARTTLS",143))
}
fn provider(d:&str)->Vec<Candidate>{
    let (smtp,imap,auth)=match d {
        "gmail.com"|"googlemail.com"=>("smtp.gmail.com","imap.gmail.com","OAuth or provider app password"),
        "outlook.com"|"hotmail.com"|"live.com"=>("smtp-mail.outlook.com","outlook.office365.com","OAuth required"),
        _=>return vec![]
    };
    vec![
        Candidate{protocol:"SMTP",host:smtp.into(),port:587,security:"STARTTLS",source:"Documented provider",auth,priority:0,weight:0},
        Candidate{protocol:"IMAP",host:imap.into(),port:993,security:"TLS",source:"Documented provider",auth,priority:0,weight:0},
    ]
}
fn parse(output:&str, name:&str, protocol:&'static str, security:&'static str) -> Result<Vec<Candidate>,()> {
    // A DNS error is not an empty/successful response.
    if output.lines().any(|l|l.starts_with(";; ->>HEADER<<-") && l.contains("status: NXDOMAIN")) {return Ok(vec![]);}
    if !output.lines().any(|l|l.starts_with(";; ->>HEADER<<-") && l.contains("status: NOERROR")) {return Err(());}
    let mut result=Vec::new();
    for line in output.lines().filter(|l| !l.starts_with(';')) {
        let v:Vec<_>=line.split_whitespace().collect();
        if v.len()!=8 || !v[0].eq_ignore_ascii_case(name) || v[2]!="IN" || v[3]!="SRV" {continue;}
        // RFC 2782 target "." explicitly means service unavailable.
        if v[7]=="." {return Ok(vec![]);}
        let Some(host)=domain(v[7]) else {continue;};
        let (Ok(priority),Ok(weight),Ok(port))=(v[4].parse::<u16>(),v[5].parse::<u16>(),v[6].parse::<u16>()) else {continue;};
        if !accepted_port(protocol,security,port) {continue;}
        result.push(Candidate{protocol,host,port,security,source:"DNS SRV",auth:"Confirm with provider",priority,weight});
    }
    result.sort_by_key(|v|(v.priority, std::cmp::Reverse(v.weight)));
    result.dedup();
    result.truncate(8);
    Ok(result)
}

#[derive(Debug)]
pub struct Report { pub candidates: Vec<Candidate>, pub unavailable: usize }
pub fn discover(d:&str)->Report {
    let Some(normalized)=domain(d) else {return Report{candidates:vec![],unavailable:4};};
    let mut candidates=provider(&normalized);
    let mut unavailable=0;
    // Use the host's existing DNS resolver configuration. No shell, custom
    // resolver, user supplied switches, authentication or endpoint testing.
    // dig is optional; missing executable is reported, not hidden.
    for (service,protocol,security) in SERVICES {
        let name=format!("{service}.{normalized}.");
        let attempt=Command::new("/usr/bin/dig").args(["-r","+time=2","+tries=1","+nosearch","+noall","+answer","+comments",&name,"SRV"]).output();
        match attempt {
            Ok(out) if out.status.success() && out.stdout.len()<=65_536=>{
                match std::str::from_utf8(&out.stdout).ok().and_then(|s|parse(s,&name,protocol,security).ok()){
                    Some(v)=>for c in v {if !candidates.iter().any(|x|x.protocol==c.protocol && x.host==c.host && x.port==c.port && x.security==c.security){candidates.push(c);}},
                    None=>unavailable+=1
                }
            },
            _=>unavailable+=1
        }
    }
    Report{candidates,unavailable}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn domain_only(){
        assert_eq!(domain(" EXAMPLE.COM. "),Some("example.com".into()));
        for bad in ["https://example.com","user@example.com","127.0.0.1","example.com/","example..com","-bad.example","-f","example.com; id",".","2001:db8::1","example.com:587"]{assert_eq!(domain(bad),None);}
    }
    #[test] fn provider_exact(){
        assert_eq!(provider("gmail.com")[0].port,587);
        assert!(provider("gmail.com.example").is_empty());
        assert_eq!(provider("outlook.com")[1].port,993);
    }
    #[test] fn srv_filtered(){
        let txt=";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 5\n_submission._tcp.example.com. 300 IN SRV 20 5 587 smtp.example.com.\n_submission._tcp.example.com. 300 IN SRV 1 5 25 mx.example.com.\nother.example.com. 300 IN SRV 1 5 587 ignored.example.com.\n_submission._tcp.example.com. 300 IN SRV 10 5 587 smtp2.example.com.\n";
        let candidates=parse(txt,"_submission._tcp.example.com.","SMTP","STARTTLS").unwrap();
        assert_eq!(candidates.len(),2);
        assert_eq!(candidates[0].host,"smtp2.example.com");
    }
    #[test] fn errors_and_disabled(){
        assert!(parse(";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL","x.","IMAP","TLS").is_err());
        assert!(parse(";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN","x.","IMAP","TLS").unwrap().is_empty());
        assert!(parse(";; ->>HEADER<<- opcode: QUERY, status: NOERROR\nx. 5 IN SRV 0 0 0 .","x.","IMAP","TLS").unwrap().is_empty());
    }
}
