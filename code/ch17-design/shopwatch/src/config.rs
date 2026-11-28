// The one config file: "key value" per line, # starts a comment.
use anyhow::{bail, Context};
use std::net::Ipv4Addr;

pub struct Config {
    pub listen: String,
    pub pin_dir: String,
    pub shop_binary: String,
    pub shop_cgroup: String,
    pub front_cgroup: String,
    pub block: Vec<(Ipv4Addr, u32)>,
    pub honeytokens: Vec<String>,
    pub vcpu_hour_dollars: f64,
}

impl Config {
    pub fn read(path: &str) -> anyhow::Result<Config> {
        let text = std::fs::read_to_string(path).context(path.to_string())?;
        let mut c = Config {
            listen: "127.0.0.1:9187".into(),
            pin_dir: "/sys/fs/bpf/shopwatch".into(),
            shop_binary: "/usr/local/bin/shop-backend".into(),
            shop_cgroup: "/sys/fs/cgroup/shop.slice/shop-backend.service"
                .into(),
            front_cgroup: "/sys/fs/cgroup/system.slice/nginx.service".into(),
            block: Vec::new(),
            honeytokens: Vec::new(),
            vcpu_hour_dollars: 0.0,
        };
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap().trim();
            let Some((key, val)) = line.split_once(char::is_whitespace)
            else {
                continue;
            };
            let val = val.trim().to_string();
            match key {
                "listen" => c.listen = val,
                "pin-dir" => c.pin_dir = val,
                "shop-binary" => c.shop_binary = val,
                "shop-cgroup" => c.shop_cgroup = val,
                "front-cgroup" => c.front_cgroup = val,
                "vcpu-hour-dollars" => c.vcpu_hour_dollars = val.parse()?,
                "block" => {
                    let (a, l) = val.split_once('/').unwrap_or((&val, "32"));
                    c.block.push((a.parse()?, l.parse()?));
                }
                "honeytoken" if val.len() < shopwatch_common::PATH_LEN => {
                    c.honeytokens.push(val)
                }
                _ => bail!("{path}:{}: cannot use '{line}'", n + 1),
            }
        }
        Ok(c)
    }
}
