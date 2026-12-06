//! Optional static IPv4 for the VM PID 1 path only.

use std::ffi::{CStr, OsStr};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{Context, Result, ensure};

#[derive(Debug, PartialEq, Eq)]
struct Config {
    address: Ipv4Addr,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
}

impl Config {
    fn parse(ip: Option<&OsStr>, gateway: Option<&OsStr>) -> Result<Option<Self>> {
        let Some(ip) = ip else {
            ensure!(gateway.is_none(), "initos_gw requires initos_ip");
            return Ok(None);
        };
        let (address, prefix) = ip
            .to_str()
            .and_then(|ip| ip.split_once('/'))
            .context("initos_ip must be an IPv4 CIDR")?;
        let address = parse_address(address).context("invalid initos_ip address")?;
        ensure!(
            !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()),
            "initos_ip prefix must be a decimal number"
        );
        let prefix = prefix.parse::<u8>().context("invalid initos_ip prefix")?;
        ensure!(prefix <= 32, "initos_ip prefix must be in 0..=32");
        let gateway = gateway
            .map(|value| {
                parse_address(value.to_str().context("initos_gw must be UTF-8")?)
                    .context("invalid initos_gw")
            })
            .transpose()?;
        Ok(Some(Self {
            address,
            prefix,
            gateway,
        }))
    }

    fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(
            u32::MAX
                .checked_shl(u32::from(32 - self.prefix))
                .unwrap_or(0),
        )
    }
}

fn parse_address(value: &str) -> Result<Ipv4Addr> {
    let ip: Ipv4Addr = value.parse().context("expected an IPv4 address")?;
    ensure!(
        ip.octets()[0] != 0 && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast(),
        "expected a unicast address usable on eth0"
    );
    Ok(ip)
}

/// Apply the launcher-provided configuration before starting guest services.
pub(super) fn setup() -> Result<()> {
    let Some(config) = Config::parse(
        std::env::var_os("initos_ip").as_deref(),
        std::env::var_os("initos_gw").as_deref(),
    )?
    else {
        return Ok(());
    };

    // SAFETY: socket returns a new fd on success.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("open IPv4 ioctl socket");
    }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut eth = interface(c"eth0");
    let mut lo = interface(c"lo");
    // Check both interfaces before making any changes.
    ioctl(&socket, libc::SIOCGIFFLAGS, &mut eth).context("read eth0 flags")?;
    ioctl(&socket, libc::SIOCGIFFLAGS, &mut lo).context("read lo flags")?;

    let mut address = interface(c"eth0");
    address.ifr_ifru.ifru_addr = sockaddr(config.address);
    ioctl(&socket, libc::SIOCSIFADDR, &mut address)
        .with_context(|| format!("set eth0 address {}", config.address))?;
    address.ifr_ifru.ifru_netmask = sockaddr(config.netmask());
    ioctl(&socket, libc::SIOCSIFNETMASK, &mut address)
        .with_context(|| format!("set eth0 netmask for /{}", config.prefix))?;

    bring_up(&socket, &mut lo).context("bring lo up")?;
    bring_up(&socket, &mut eth).context("bring eth0 up")?;
    if let Some(gateway) = config.gateway {
        // All unused route fields are zero; destination and mask are both /0.
        let mut route: libc::rtentry = unsafe { std::mem::zeroed() };
        route.rt_dst = sockaddr(Ipv4Addr::UNSPECIFIED);
        route.rt_genmask = sockaddr(Ipv4Addr::UNSPECIFIED);
        route.rt_gateway = sockaddr(gateway);
        route.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
        route.rt_dev = eth.ifr_name.as_mut_ptr();
        ioctl(&socket, libc::SIOCADDRT, &mut route)
            .with_context(|| format!("add default IPv4 route via {gateway} on eth0"))?;
    }
    Ok(())
}

fn interface(name: &CStr) -> libc::ifreq {
    // SAFETY: all-zero is a valid ifreq. Only fixed names "lo" and "eth0" are used.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in request.ifr_name.iter_mut().zip(name.to_bytes_with_nul()) {
        *dst = *src as libc::c_char;
    }
    request
}

fn bring_up(socket: &OwnedFd, request: &mut libc::ifreq) -> io::Result<()> {
    // SAFETY: SIOCGIFFLAGS filled this member of the union.
    let flags = unsafe { request.ifr_ifru.ifru_flags };
    let up = libc::IFF_UP as libc::c_short;
    if flags & up == 0 {
        request.ifr_ifru.ifru_flags = flags | up;
        ioctl(socket, libc::SIOCSIFFLAGS, request)?;
    }
    Ok(())
}

fn sockaddr(ip: Ipv4Addr) -> libc::sockaddr {
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: Linux sockaddr_in is fully initialized and fits the sockaddr
    // storage used by these ioctls; transmute copies the bytes without aliasing.
    unsafe { std::mem::transmute(addr) }
}

fn ioctl<T>(socket: &OwnedFd, command: libc::c_ulong, request: &mut T) -> io::Result<()> {
    // SAFETY: each call pairs its request code with the corresponding Linux
    // ABI struct, which remains live and writable through the syscall.
    if unsafe { libc::ioctl(socket.as_raw_fd(), command as _, request as *mut T) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(ip: Option<&str>, gateway: Option<&str>) -> Result<Option<Config>> {
        Config::parse(ip.map(OsStr::new), gateway.map(OsStr::new))
    }

    #[test]
    fn configuration_is_optional() {
        assert_eq!(parse(None, None).unwrap(), None);
        assert!(parse(None, Some("192.168.5.1")).is_err());
        assert_eq!(
            parse(Some("192.168.5.2/24"), None)
                .unwrap()
                .unwrap()
                .gateway,
            None
        );
    }

    #[test]
    fn parses_launcher_config_and_netmasks() {
        let config = parse(Some("192.168.5.2/24"), Some("192.168.5.1"))
            .unwrap()
            .unwrap();
        assert_eq!(config.address, Ipv4Addr::new(192, 168, 5, 2));
        assert_eq!(config.gateway, Some(Ipv4Addr::new(192, 168, 5, 1)));
        assert_eq!(config.netmask(), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(
            Config {
                prefix: 0,
                ..config
            }
            .netmask(),
            Ipv4Addr::UNSPECIFIED
        );
        assert_eq!(
            Config {
                prefix: 32,
                ..config
            }
            .netmask(),
            Ipv4Addr::BROADCAST
        );
    }

    #[test]
    fn rejects_malformed_or_unusable_addresses() {
        for ip in [
            "",
            "192.168.5.2",
            "192.168.5.2/33",
            "192.168.5.2/+3",
            "::1/24",
            "0.0.0.0/24",
        ] {
            assert!(parse(Some(ip), None).is_err(), "{ip}");
        }
        for gateway in ["", "192.168.5.1/24", "::1", "224.0.0.1"] {
            assert!(
                parse(Some("192.168.5.2/24"), Some(gateway)).is_err(),
                "{gateway}"
            );
        }
    }
}
