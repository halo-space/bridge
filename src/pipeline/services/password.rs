use super::*;
use crate::pkg::password::Codecs;

pub(super) async fn verify(
    users: &impl Users,
    codecs: &Codecs,
    node: &Node,
    data: &Value,
) -> Result<Output> {
    let Kind::Verify(kind) = &node.kind else {
        return Err(Error::Unsupported(node.id.clone()));
    };
    let password = string(data, "password")?;
    let user = match kind.as_str() {
        "email.password" => {
            EmailPassword::authenticate_with(users, &string(data, "email")?, &password, codecs)
                .await?
        }
        "phone.password" => {
            PhonePassword::authenticate_with(users, &string(data, "phone")?, &password, codecs)
                .await?
        }
        "password" | "account.password" => {
            Account::authenticate_with(users, &string(data, "account")?, &password, codecs).await?
        }
        _ => return Err(Error::Unsupported(node.id.clone())),
    };
    Ok(identity_pass(user))
}
