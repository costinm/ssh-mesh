pub mod activation;
mod compartment;
/// Generated API data types from the normative mesh-init API.md catalog.
#[doc(hidden)]
pub mod api;
pub mod generated_api_ids;
pub mod cgroup;
pub mod config;
pub(crate) mod console_tty;
pub mod daemon;
pub mod event_handlers;
pub mod exec;
pub mod hooks;
pub mod logging;
pub mod netlink_route;
pub mod network;
pub mod notify;
pub mod observer;
pub mod pressure;
pub mod process;
pub use mesh::protocol;
pub mod resource;
pub mod seed;
pub mod server;
pub mod states;
pub mod supervisor_config;
pub mod uevent;

#[cfg(test)]
pub(crate) fn env_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}
