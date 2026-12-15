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
