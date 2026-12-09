use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductionChange {
    pub change_id: String,
    pub work_order_id: String,
    pub machine_id: String,
    pub attribute: String,
    pub previous_value: String,
    pub new_value: String,
    pub approved_by: String,
    pub occurred_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    sequence: u64,
    change: ProductionChange,
    previous_digest: String,
    digest: String,
}

impl AuditEvent {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn change(&self) -> &ProductionChange {
        &self.change
    }

    pub fn previous_digest(&self) -> &str {
        &self.previous_digest
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AuditRegistry {
    events: Vec<AuditEvent>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegistryError {
    EmptyField(&'static str),
    NoOpChange,
    DuplicateChangeId,
    TimestampRegression,
    SequenceOverflow,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerificationError {
    InvalidChange { index: usize },
    DuplicateChangeId { index: usize },
    TimestampRegression { index: usize },
    SequenceMismatch { index: usize },
    PreviousDigestMismatch { index: usize },
    DigestMismatch { index: usize },
    SequenceOverflow,
}

const GENESIS_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const HEX: &[u8; 16] = b"0123456789abcdef";

impl AuditRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    /// Appends a validated production change to the timestamp-ordered digest chain.
    pub fn append(&mut self, change: ProductionChange) -> Result<(), RegistryError> {
        validate_change(&change)?;
        if self
            .events
            .iter()
            .any(|event| event.change.change_id == change.change_id)
        {
            return Err(RegistryError::DuplicateChangeId);
        }
        if self
            .events
            .last()
            .is_some_and(|event| change.occurred_at < event.change.occurred_at)
        {
            return Err(RegistryError::TimestampRegression);
        }
        let sequence = self
            .events
            .last()
            .map_or(Some(1), |event| event.sequence.checked_add(1))
            .ok_or(RegistryError::SequenceOverflow)?;
        let previous_digest = self
            .events
            .last()
            .map_or(GENESIS_DIGEST, |event| event.digest.as_str())
            .to_owned();
        let digest = calculate_digest(sequence, &change, &previous_digest);
        self.events.push(AuditEvent {
            sequence,
            change,
            previous_digest,
            digest,
        });
        Ok(())
    }

    /// Checks the sequence, domain invariants, timestamps, links, and SHA-256 digests.
    pub fn verify(&self) -> Result<(), VerificationError> {
        let mut previous_digest = GENESIS_DIGEST;
        let mut previous_timestamp = None;
        let mut change_ids = BTreeSet::new();
        let mut expected_sequence = 1_u64;

        for (index, event) in self.events.iter().enumerate() {
            if event.sequence != expected_sequence {
                return Err(VerificationError::SequenceMismatch { index });
            }
            validate_change(&event.change)
                .map_err(|_| VerificationError::InvalidChange { index })?;
            if !change_ids.insert(event.change.change_id.as_str()) {
                return Err(VerificationError::DuplicateChangeId { index });
            }
            if previous_timestamp.is_some_and(|timestamp| event.change.occurred_at < timestamp) {
                return Err(VerificationError::TimestampRegression { index });
            }
            if event.previous_digest != previous_digest {
                return Err(VerificationError::PreviousDigestMismatch { index });
            }
            if calculate_digest(event.sequence, &event.change, &event.previous_digest)
                != event.digest
            {
                return Err(VerificationError::DigestMismatch { index });
            }

            previous_digest = &event.digest;
            previous_timestamp = Some(event.change.occurred_at);
            expected_sequence = expected_sequence
                .checked_add(1)
                .ok_or(VerificationError::SequenceOverflow)?;
        }
        Ok(())
    }
}

fn validate_change(change: &ProductionChange) -> Result<(), RegistryError> {
    for (name, value) in [
        ("change_id", &change.change_id),
        ("work_order_id", &change.work_order_id),
        ("machine_id", &change.machine_id),
        ("attribute", &change.attribute),
        ("previous_value", &change.previous_value),
        ("new_value", &change.new_value),
        ("approved_by", &change.approved_by),
    ] {
        if value.trim().is_empty() {
            return Err(RegistryError::EmptyField(name));
        }
    }
    if change.previous_value == change.new_value {
        return Err(RegistryError::NoOpChange);
    }
    Ok(())
}

fn calculate_digest(sequence: u64, change: &ProductionChange, previous_digest: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"eco-manufacturing-audit-registry:v1");
    hasher.update(sequence.to_be_bytes());
    hasher.update(change.occurred_at.to_be_bytes());
    for field in [
        change.change_id.as_str(),
        change.work_order_id.as_str(),
        change.machine_id.as_str(),
        change.attribute.as_str(),
        change.previous_value.as_str(),
        change.new_value.as_str(),
        change.approved_by.as_str(),
        previous_digest,
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }

    let mut encoded = String::with_capacity(64);
    for byte in hasher.finalize() {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::{AuditRegistry, ProductionChange, RegistryError, VerificationError};

    fn change(id: &str, occurred_at: u64) -> ProductionChange {
        ProductionChange {
            change_id: id.into(),
            work_order_id: "work-order-17".into(),
            machine_id: "press-3".into(),
            attribute: "temperature_limit".into(),
            previous_value: "180".into(),
            new_value: "185".into(),
            approved_by: "operator-9".into(),
            occurred_at,
        }
    }

    #[test]
    fn creates_a_deterministic_linked_audit_chain() {
        let records = [change("change-a", 100), change("change-b", 100)];
        let mut first = AuditRegistry::new();
        let mut second = AuditRegistry::new();
        for record in records.clone() {
            first.append(record).expect("valid change");
        }
        for record in records {
            second.append(record).expect("valid change");
        }

        assert_eq!(first, second);
        assert_eq!(first.events()[0].sequence(), 1);
        assert_eq!(first.events()[1].sequence(), 2);
        assert_eq!(
            first.events()[1].previous_digest(),
            first.events()[0].digest()
        );
        assert_eq!(first.events()[0].digest().len(), 64);
        assert!(first.verify().is_ok());
    }

    #[test]
    fn rejects_invalid_changes_without_mutating_the_registry() {
        let mut registry = AuditRegistry::new();
        let mut blank = change("change-a", 100);
        blank.machine_id = " \t".into();
        assert_eq!(
            registry.append(blank),
            Err(RegistryError::EmptyField("machine_id"))
        );

        let mut no_op = change("change-a", 100);
        no_op.new_value = no_op.previous_value.clone();
        assert_eq!(registry.append(no_op), Err(RegistryError::NoOpChange));
        assert!(registry.events().is_empty());
    }

    #[test]
    fn rejects_duplicate_ids_and_regressing_timestamps() {
        let mut registry = AuditRegistry::new();
        registry
            .append(change("change-a", 100))
            .expect("first change");
        assert_eq!(
            registry.append(change("change-a", 101)),
            Err(RegistryError::DuplicateChangeId)
        );
        assert_eq!(
            registry.append(change("change-b", 99)),
            Err(RegistryError::TimestampRegression)
        );
        assert_eq!(registry.events().len(), 1);
        assert!(registry.verify().is_ok());
    }

    #[test]
    fn detects_changed_production_data_and_changed_chain_links() {
        let mut data_tamper = AuditRegistry::new();
        data_tamper
            .append(change("change-a", 100))
            .expect("valid change");
        data_tamper.events[0].change.new_value = "190".into();
        assert_eq!(
            data_tamper.verify(),
            Err(VerificationError::DigestMismatch { index: 0 })
        );

        let mut link_tamper = AuditRegistry::new();
        link_tamper
            .append(change("change-a", 100))
            .expect("valid change");
        link_tamper.events[0].previous_digest = "bad-link".into();
        assert_eq!(
            link_tamper.verify(),
            Err(VerificationError::PreviousDigestMismatch { index: 0 })
        );
    }

    #[test]
    fn detects_corrupted_middle_of_a_chain() {
        let mut registry = AuditRegistry::new();
        registry
            .append(change("change-a", 100))
            .expect("first change");
        registry
            .append(change("change-b", 101))
            .expect("second change");
        registry
            .append(change("change-c", 102))
            .expect("third change");
        registry.events[1].change.approved_by = "someone-else".into();

        assert_eq!(
            registry.verify(),
            Err(VerificationError::DigestMismatch { index: 1 })
        );
    }
}
