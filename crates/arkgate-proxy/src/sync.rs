//! Background state exchange. Request handlers never own a store connection.
use crate::limits::{Delta, Key};
use std::time::Duration;

// contract
pub struct Aggregate {
    pub key: Key,
    pub debt: Duration,
    pub denied: Duration,
}

pub trait StateStore: Send {
    type Error;
    fn exchange(&mut self, batch: &[Delta]) -> Result<Vec<Aggregate>, Self::Error>;
    fn publish(&mut self, key: Key, lifetime: Duration) -> Result<(), Self::Error>;
}

use crate::{limits::Governor, metrics::Metrics};
use redis::{Connection, RedisResult, cmd};
use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering, mpsc},
    thread,
};

const INTERVAL: Duration = Duration::from_millis(200);
const PRIORITY: Duration = Duration::from_millis(50);
const VERDICTS: &str = "arkgate:denied";
struct Store(Connection);
impl Store {
    fn connect(addr: SocketAddr) -> RedisResult<Self> {
        let c = redis::Client::open(format!("redis://{addr}/"))?
            .get_connection_with_timeout(INTERVAL)?;
        c.set_read_timeout(Some(INTERVAL))?;
        c.set_write_timeout(Some(INTERVAL))?;
        Ok(Self(c))
    }

    fn verdicts(&mut self, g: &Governor) -> RedisResult<()> {
        let now = g.micros();
        let results: Vec<(Vec<u8>, u64)> = cmd("EVAL")
            .arg(
                r#"
            local t=redis.call('TIME')
            local now=t[1]*1000+math.floor(t[2]/1000)
            redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now)
            local rows=redis.call('ZRANGE',KEYS[1],0,4095,'WITHSCORES')
            local result={}
            for i=1,#rows,2 do
                result[#result+1]={rows[i],rows[i+1]-now}
            end
            return result"#,
            )
            .arg(1)
            .arg(VERDICTS)
            .query(&mut self.0)?;
        g.remote.store(Arc::new(
            results
                .into_iter()
                .filter_map(|(bytes, ttl)| {
                    Some((
                        bytes.try_into().ok()?,
                        now.saturating_add(ttl.saturating_mul(1000)),
                    ))
                })
                .collect(),
        ));
        Ok(())
    }
}

impl StateStore for Store {
    type Error = redis::RedisError;
    fn exchange(&mut self, batch: &[Delta]) -> RedisResult<Vec<Aggregate>> {
        // Redis time-to-live represents remaining GCRA debt. The script is
        // atomic and independent of the monotonic clocks on other replicas.
        let mut query = cmd("EVAL");
        query
            .arg(
                r#"
            local result={}
            for i,key in ipairs(KEYS) do
                local n=i-1
                local cost=tonumber(ARGV[n+1])
                local debt=math.max(0,redis.call('PTTL',key))+cost
                redis.call('SET',key,'1','PX',debt)
                result[i]=debt
            end
            return result"#,
            )
            .arg(batch.len());
        for d in batch {
            query.arg([b"arkgate:debt:".as_slice(), &d.key].concat());
        }
        for d in batch {
            query.arg(
                d.period
                    .saturating_mul(d.count.into())
                    .div_ceil(1000)
                    .min(i32::MAX as u64),
            );
        }
        let debts: Vec<u64> = query.query(&mut self.0)?;
        Ok(batch
            .iter()
            .zip(debts)
            .map(|(d, ms)| {
                let debt = Duration::from_millis(ms);
                Aggregate {
                    key: d.key,
                    debt,
                    denied: debt.saturating_sub(Duration::from_micros(
                        d.period.saturating_mul(d.burst.into()),
                    )),
                }
            })
            .collect())
    }

    fn publish(&mut self, key: Key, lifetime: Duration) -> RedisResult<()> {
        cmd("EVAL")
            .arg(
                r#"
            local t=redis.call('TIME')
            local until_ms=t[1]*1000+math.floor(t[2]/1000)+tonumber(ARGV[2])
            redis.call('ZADD',KEYS[1],'GT',until_ms,ARGV[1])
            redis.call('ZREMRANGEBYRANK',KEYS[1],0,-4097)
            return 1"#,
            )
            .arg(1)
            .arg(VERDICTS)
            .arg(key.as_slice())
            .arg(lifetime.as_millis().max(1) as u64)
            .query(&mut self.0)
    }
}

fn flush(store: &mut Store, g: &Governor) -> RedisResult<()> {
    cmd("PING").query::<String>(&mut store.0)?;
    for group in g.groups.load().values() {
        for batch in group.drain().chunks(128) {
            let now = g.micros();
            for a in store.exchange(batch)? {
                let arrival = now.saturating_add(a.debt.as_micros() as u64);
                let until = now.saturating_add(a.denied.as_micros() as u64);
                group.merge(a.key, arrival, until);
                if !a.denied.is_zero() {
                    store.publish(a.key, a.denied)?
                }
            }
        }
    }
    Ok(())
}

pub fn start(
    addr: SocketAddr,
    gov: &Arc<Governor>,
    metrics: Metrics,
) -> crate::snapshot::Result<()> {
    let (tx, rx) = mpsc::sync_channel(4096);
    gov.notices.set(tx).map_err(|_| "store already running")?;
    let weak = Arc::downgrade(gov);
    thread::Builder::new()
        .name("limit-sync".into())
        .spawn(move || {
            let mut conn = None;
            while let Some(g) = weak.upgrade() {
                let mut store = conn.take().or_else(|| Store::connect(addr).ok());
                let online = store.as_mut().is_some_and(|s| flush(s, &g).is_ok());
                if online {
                    conn = store;
                }
                g.health.online.store(online, Ordering::Relaxed);
                metrics.store(online, g.health.evictions.load(Ordering::Relaxed));
                drop(g);
                thread::sleep(INTERVAL);
            }
        })?;
    let weak = Arc::downgrade(gov);
    thread::Builder::new()
        .name("limit-priority".into())
        .spawn(move || {
            let mut conn = None;
            while let Some(g) = weak.upgrade() {
                let mut store = conn.take().or_else(|| Store::connect(addr).ok());
                if let Some(s) = store.as_mut() {
                    let sent = rx.try_iter().take(128).try_for_each(|(key, expiry)| {
                        let ttl = expiry.saturating_sub(g.micros());
                        if ttl > 0 {
                            s.publish(key, Duration::from_micros(ttl))?
                        }
                        RedisResult::<()>::Ok(())
                    });
                    if sent.is_ok() && s.verdicts(&g).is_ok() {
                        conn = store;
                    }
                }
                drop(g);
                thread::sleep(PRIORITY);
            }
        })?;
    Ok(())
}
