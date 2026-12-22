//! The steps of a new secret (Story 4.5, AC4). The derivation of the recovery secret is tested beside
//! the passphrase's, in `argon2id/tests.rs`.

use super::*;
use crate::test_support::written_secrets;
use crate::written_secret::{SECRET_GROUP_LEN, TYPED_TEXT_MAX_LEN};

/// A new secret, shown, and the text shown.
fn shown() -> (ShownRecoverySecret, String) {
    NewRecoverySecret::generate()
        .expect("secret")
        .show(|text| String::from_utf8(text.to_vec()).expect("ASCII"))
        .expect("shown")
}

/// The groups of `text` whose numbers are `asked`.
fn groups_in(text: &str, asked: [usize; RETYPED_GROUPS]) -> [&str; RETYPED_GROUPS] {
    asked.map(|group| text.split('-').nth(group - 1).expect("a group"))
}

/// AC4, an unbiased choice: over every byte the generator gives, each choice of groups is given
/// equally often, and there are as many as the binomial coefficient says.
#[test]
fn every_choice_of_groups_is_as_likely() {
    let mut given = std::collections::BTreeMap::new();
    for groups in (0..=u8::MAX).filter_map(groups_of) {
        assert!(groups.is_sorted_by(|one, next| one < next), "{groups:?}");
        assert!(groups[0] >= 1 && groups[RETYPED_GROUPS - 1] <= SECRET_GROUPS);
        *given.entry(groups).or_insert(0) += 1;
    }
    let choices = (0..RETYPED_GROUPS).fold(1, |count, taken| {
        count * (SECRET_GROUPS - taken) / (taken + 1)
    });
    assert_eq!(given.len(), choices);
    let times = given.values().next().copied();
    assert!(given.values().all(|count| Some(*count) == times));
}

/// AC4: the choice is drawn anew for each secret.
#[test]
fn the_groups_asked_vary() {
    let asked: std::collections::BTreeSet<_> =
        (0..64).map(|_| random_groups().expect("random")).collect();
    assert!(asked.len() > 8, "{asked:?}");
}

/// AC4: the asked groups confirm the secret, whatever the case; the others are not looked at,
/// since the member never types them.
#[test]
fn the_asked_groups_confirm_a_secret() {
    let _alone = written_secrets();
    let (secret, text) = shown();
    let lower = text.to_lowercase();
    let typed = groups_in(&lower, secret.asked_groups());
    let confirmed = secret.confirm(typed).ok().expect("confirmed");
    let typed_whole = RecoverySecret::read(&text).expect("read");
    let symbols =
        |secret: &WrittenSecret<Recovery>| secret.with_symbols(<[u8]>::to_vec).expect("lent");
    assert!(symbols(confirmed.written()) == symbols(typed_whole.written()));
}

/// AC4: one wrong symbol in any place of any asked group, a short or long group, an empty one, or
/// the asked groups in another order refuse the secret, name the first group that differs, and
/// leave it to confirm with the same groups.
#[test]
fn a_wrong_group_is_refused_and_may_be_typed_again() {
    let _alone = written_secrets();
    let (mut secret, text) = shown();
    let asked = secret.asked_groups();
    let right = groups_in(&text, asked);
    let mut wrong = Vec::new();
    for at in 0..RETYPED_GROUPS {
        for place in 0..SECRET_GROUP_LEN {
            let mut group: Vec<char> = right[at].chars().collect();
            group[place] = if group[place] == '7' { '9' } else { '7' };
            wrong.push((at, group.into_iter().collect::<String>()));
        }
        wrong.push((at, String::new()));
        wrong.push((at, right[at][..SECRET_GROUP_LEN - 1].to_string()));
        wrong.push((at, format!("{}7", right[at])));
        // Right but for its separators, and refused unread.
        wrong.push((at, right[at].to_string() + &"-".repeat(TYPED_TEXT_MAX_LEN)));
        wrong.push((at, right[(at + 1) % RETYPED_GROUPS].to_string()));
    }
    for (at, group) in &wrong {
        let mut typed = right;
        typed[*at] = group;
        let refused = secret.confirm(typed).err().expect("refused");
        assert_eq!(
            refused.error,
            WrittenSecretError::Group { group: asked[*at] }.into(),
            "{group:?}"
        );
        secret = refused.shown;
        assert_eq!(secret.asked_groups(), asked);
    }
    assert!(secret.confirm(right).is_ok());
}
