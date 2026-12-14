use crate::error::Result;
use crate::types::Device;

pub trait Devices: Send + Sync {
    fn save(&self, device: Device) -> impl Future<Output = Result<()>> + Send;
    fn find(&self, device_id: &str) -> impl Future<Output = Result<Option<Device>>> + Send;
    fn update(&self, device: Device) -> impl Future<Output = Result<bool>> + Send;
    fn revoke(&self, device_id: &str) -> impl Future<Output = Result<bool>> + Send;
}
