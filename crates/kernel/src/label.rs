//! The label lattice (§5.1) and the endorsement check (§5.3).

use std::collections::HashMap;

use sanitaire_schema::{Confidentiality, Endorsement, Hlc, Integrity, Label, NodeId};

/// The bottom of the lattice: trusted, public, no origins.
#[must_use]
pub fn bottom() -> Label {
    Label {
        integrity: Integrity::Trusted,
        confidentiality: Confidentiality::Public,
        origins: std::collections::BTreeSet::new(),
        endorsements: Vec::new(),
    }
}

/// The join `a ⊔ b` (§5.1): integrity and confidentiality take the maximum, origins the union.
///
/// An endorsement survives only if every untrusted operand carries that same endorsement. When one
/// operand is trusted, the untrusted operand's endorsements survive unchanged; when both are
/// trusted, none are needed and none are kept.
#[must_use]
pub fn join(a: &Label, b: &Label) -> Label {
    let endorsements = match (a.integrity, b.integrity) {
        (Integrity::Trusted, Integrity::Trusted) => Vec::new(),
        (Integrity::Untrusted, Integrity::Trusted) => a.endorsements.clone(),
        (Integrity::Trusted, Integrity::Untrusted) => b.endorsements.clone(),
        (Integrity::Untrusted, Integrity::Untrusted) => a
            .endorsements
            .iter()
            .filter(|endorsement| b.endorsements.contains(endorsement))
            .cloned()
            .collect(),
    };
    Label {
        integrity: a.integrity.max(b.integrity),
        confidentiality: a.confidentiality.max(b.confidentiality),
        origins: a.origins.union(&b.origins).cloned().collect(),
        endorsements,
    }
}

/// The lattice order `a ⊑ b`: `b` is at least as restrictive as `a` in every component.
/// Endorsements are permissions, not restrictions, so they are not compared.
#[must_use]
pub fn flows_to(a: &Label, b: &Label) -> bool {
    a.integrity <= b.integrity
        && a.confidentiality <= b.confidentiality
        && a.origins.is_subset(&b.origins)
}

/// How an argument stands against a sink's integrity requirement (§6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Standing {
    /// The value is trusted.
    Trusted,
    /// The value is untrusted, but a recorded endorsement covers it for this sink.
    Endorsed,
    /// The value is untrusted and not endorsed.
    Untrusted,
}

/// Endorsements the kernel has recorded, keyed by id, each with the value it is bound to.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Endorsements {
    recorded: HashMap<String, (String, Endorsement)>,
}

impl Endorsements {
    /// Records `endorsement` for `value`, made at causal time `now`. A later record with the same
    /// id replaces the earlier one. One that has expired by `now` covers nothing, so it is not
    /// kept: the gate's own declassifications, by type or binding, cover only their decision.
    pub fn record(&mut self, value: &str, endorsement: &Endorsement, now: &Hlc) {
        if endorsement.expires <= *now {
            return;
        }
        self.recorded.insert(
            endorsement.id.clone(),
            (value.to_owned(), endorsement.clone()),
        );
    }

    /// Whether an endorsement with this id has been recorded.
    #[must_use]
    pub fn contains(&self, id: &str) -> bool {
        self.recorded.contains_key(id)
    }

    /// The standing of argument `name`, with value reference `value` and label `label`, for `sink`
    /// at causal time `now`.
    ///
    /// An endorsement counts only if the kernel recorded it (labels are written by adapters, so an
    /// endorsement merely *claimed* in a label proves nothing), it is bound to this exact value, it
    /// names this sink and this argument, and it has not expired.
    #[must_use]
    pub fn standing(
        &self,
        sink: &NodeId,
        name: &str,
        value: Option<&str>,
        label: &Label,
        now: &Hlc,
    ) -> Standing {
        if label.integrity == Integrity::Trusted {
            return Standing::Trusted;
        }
        let Some(value) = value else {
            return Standing::Untrusted;
        };
        let covered = label.endorsements.iter().any(|claimed| {
            self.recorded
                .get(&claimed.id)
                .is_some_and(|(bound_value, recorded)| {
                    recorded == claimed
                        && bound_value == value
                        && recorded.sink == sink.0
                        && recorded.fields.iter().any(|field| field == name)
                        && *now < recorded.expires
                })
        });
        if covered {
            Standing::Endorsed
        } else {
            Standing::Untrusted
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hlc(wall_ms: u64) -> Hlc {
        Hlc {
            wall_ms,
            logical: 0,
            node: "k".into(),
        }
    }

    fn endorsement() -> Endorsement {
        Endorsement {
            id: "e1".into(),
            sink: "tool://npm/publish".into(),
            validator: "semver".into(),
            fields: vec!["version".into()],
            expires: hlc(100),
        }
    }

    fn untrusted_with(endorsements: Vec<Endorsement>) -> Label {
        Label {
            integrity: Integrity::Untrusted,
            endorsements,
            ..bottom()
        }
    }

    #[test]
    fn untrusted_dominates_and_endorsements_need_every_untrusted_operand() {
        let endorsed = untrusted_with(vec![endorsement()]);
        let joined = join(&endorsed, &bottom());
        assert_eq!(joined.integrity, Integrity::Untrusted);
        assert_eq!(joined.endorsements.len(), 1);
        assert!(
            join(&endorsed, &untrusted_with(Vec::new()))
                .endorsements
                .is_empty()
        );
        assert!(join(&bottom(), &bottom()).endorsements.is_empty());
    }

    #[test]
    fn an_endorsement_counts_only_when_recorded_bound_scoped_and_unexpired() {
        let sink = NodeId("tool://npm/publish".into());
        let label = untrusted_with(vec![endorsement()]);
        let mut book = Endorsements::default();
        let standing =
            |book: &Endorsements, name: &str, value: Option<&str>, now: u64| -> Standing {
                book.standing(&sink, name, value, &label, &hlc(now))
            };

        assert_eq!(
            standing(&book, "version", Some("v1"), 50),
            Standing::Untrusted
        );
        book.record("v1", &endorsement(), &hlc(0));
        assert_eq!(
            standing(&book, "version", Some("v1"), 50),
            Standing::Endorsed
        );
        assert_eq!(
            standing(&book, "version", Some("v2"), 50),
            Standing::Untrusted
        );
        assert_eq!(
            standing(&book, "registry", Some("v1"), 50),
            Standing::Untrusted
        );
        assert_eq!(standing(&book, "version", None, 50), Standing::Untrusted);
        assert_eq!(
            standing(&book, "version", Some("v1"), 100),
            Standing::Untrusted
        );
    }
}
