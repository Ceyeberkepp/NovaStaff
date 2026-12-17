//! Conservative outbound policy. No network requests or DNS resolution are performed here.
use std::net::{IpAddr,Ipv4Addr,Ipv6Addr,SocketAddr};
fn v4(ip:Ipv4Addr)->bool{
 let [a,b,c,_]=ip.octets();
 !(a==0||a==10||a==127||a>=224||(a==100&&(64..=127).contains(&b))||(a==169&&b==254)||(a==172&&(16..=31).contains(&b))||(a==192&&(b==168||b==0&&c<=2||b==88&&c==99))||(a==198&&(b==18||b==19||b==51&&c==100))||(a==203&&b==0&&c==113))
}
fn v6(ip:Ipv6Addr)->bool{
 let s=ip.segments();
 // Only current global unicast allocation; exclude special-purpose ranges conservatively.
 (s[0]&0xe000)==0x2000 && s[0]!=0x2002 && !(s[0]==0x2001&&s[1]<=0x01ff) && !(s[0]==0x2001&&s[1]==0x0db8) && !(s[0]==0x3fff&&s[1]<=0x0fff)
}
pub fn public_address(ip:IpAddr)->bool{match ip{IpAddr::V4(ip)=>v4(ip),IpAddr::V6(ip)=>v6(ip)}}
/// Reject the entire resolution if any address is unsafe. The caller must connect only
/// to a returned pinned address, preserve the original hostname for TLS verification,
/// disable redirects and proxies, and apply an independent network egress policy.
pub fn approved_addresses(addresses:&[SocketAddr])->Option<Vec<SocketAddr>>{
 if addresses.is_empty()||addresses.len()>32||addresses.iter().any(|a|a.port()!=443||!public_address(a.ip())||matches!(a,SocketAddr::V6(v) if v.scope_id()!=0||v.flowinfo()!=0)){return None}
 let mut out=Vec::new();for a in addresses{if !out.contains(a){out.push(*a)}}Some(out)
}
#[cfg(test)]mod tests{use super::*;
#[test]fn special_ranges(){for s in ["0.0.0.0","10.1.2.3","100.64.0.1","127.0.0.1","169.254.169.254","172.16.0.1","192.168.1.1","192.0.2.1","198.18.0.1","198.51.100.1","203.0.113.1","224.0.0.1","255.255.255.255","::","::1","::ffff:8.8.8.8","64:ff9b::a00:1","fc00::1","fe80::1","ff02::1","2001:db8::1","2002:7f00:1::1","3fff::1"]{assert!(!public_address(s.parse().unwrap()),"{s}");}assert!(public_address("8.8.8.8".parse().unwrap()));assert!(public_address("2606:4700::1111".parse().unwrap()));}
#[test]fn reject_mixed_answers(){let a:SocketAddr="8.8.8.8:443".parse().unwrap();let b:SocketAddr="127.0.0.1:443".parse().unwrap();assert_eq!(approved_addresses(&[a,a]),Some(vec![a]));assert!(approved_addresses(&[a,b]).is_none());assert!(approved_addresses(&[]).is_none());assert!(approved_addresses(&["8.8.8.8:80".parse().unwrap()]).is_none());}
}
