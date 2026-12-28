//! The outward side: an API key presented to the far side (ADR-0019 clause
//! 3, amendment 2026-12-04), in this module, which checks one inward.
//!
//! No standard stands behind an API key, and none says where it travels:
//! the header or the parameter is the protocol's, a setting of its
//! technology, and the key goes into it as it is held. So a key holding a
//! control character, which would end the field it rides in, is refused
//! before anything is written, without saying the key; and any key is
//! refused on a clear channel, where whoever is on the path reads it.

use authenticate::AuthenticateError;
use authenticate::mechanism;
use authenticate::present::{
    Channel, Exchange, Form, Frame, Identity, Once, Presenter, Said, kept_secret, unpresented,
};
use xcore::{Mechanism, SecretKind};

/// A key in a field the protocol names.
pub const KEY: Form = Form::new(Frame::Key, "");

/// The key a Party's `api-key` identity holds, presented.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApiKeyPresenter;

impl Presenter for ApiKeyPresenter {
    fn mechanism(&self) -> Mechanism {
        mechanism::api_key()
    }

    fn forms(&self) -> &'static [Form] {
        &[KEY]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != KEY {
            return Err(unpresented(&self.mechanism(), form));
        }
        kept_secret(
            &self.mechanism(),
            form,
            *channel,
            "it travels as it is held",
        )?;
        let key = identity.held(SecretKind::Password, "api-key")?;
        if key.is_empty() || key.chars().any(char::is_control) {
            return Err(AuthenticateError::new(format!(
                "the API key of the secret '{}' is empty or holds a control character, \
                 and is not sent",
                identity.secret.name()
            )));
        }
        Ok(Once::saying(Said::from(key.to_string())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcore::{Secret, SecretName};

    fn key(value: &str) -> Secret {
        let name = SecretName::new("party-x.key").expect("party-x.key should be a secret's name");
        Secret::new(name, SecretKind::Password, value.as_bytes().to_vec())
            .expect("the key should be a password secret")
    }

    #[test]
    fn a_key_goes_out_as_held_and_one_ending_its_field_or_on_a_clear_channel_is_refused() {
        let held = key("xk_drawn-1");
        let said = ApiKeyPresenter
            .said(Identity::new("party-x", &held), KEY, &Channel::protected())
            .expect("the key should be said");
        assert_eq!(said.bytes(), b"xk_drawn-1");
        assert!(!format!("{said:?}").contains("xk_"));

        let broken = key("xk_drawn-2\r\nX-Forged: 1");
        let refused = ApiKeyPresenter
            .said(
                Identity::new("party-x", &broken),
                KEY,
                &Channel::protected(),
            )
            .expect_err("a key holding a control character should be refused");
        let clear = ApiKeyPresenter
            .said(Identity::new("party-x", &held), KEY, &Channel::clear())
            .expect_err("a key on a clear channel should be refused");
        assert!(clear.message.contains("this one is clear"), "{clear}");
        assert!(!clear.message.contains("drawn"), "{clear}");
        assert!(refused.message.contains("party-x.key"), "{refused}");
        assert!(!refused.message.contains("drawn-2"), "{refused}");

        let bearer = Form::new(Frame::Authorization, "Bearer");
        assert!(
            ApiKeyPresenter
                .present(
                    Identity::new("party-x", &held),
                    bearer,
                    &Channel::protected()
                )
                .is_err()
        );
    }
}
