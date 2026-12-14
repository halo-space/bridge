use crate::error::Result;
use crate::types::User;
pub trait Users: Send + Sync {
    fn find_by_username(&self, username: &str)
    -> impl Future<Output = Result<Option<User>>> + Send;
    fn find_by_phone(&self, phone: &str) -> impl Future<Output = Result<Option<User>>> + Send;
    fn find_by_email(&self, email: &str) -> impl Future<Output = Result<Option<User>>> + Send;
}
