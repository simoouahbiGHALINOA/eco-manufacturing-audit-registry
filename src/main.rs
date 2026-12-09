use eco_manufacturing_audit_registry::{AuditRegistry, ProductionChange};

fn main() {
    let change = ProductionChange {
        change_id: "change-001".into(),
        work_order_id: "work-order-17".into(),
        machine_id: "press-3".into(),
        attribute: "temperature_limit".into(),
        previous_value: "180".into(),
        new_value: "185".into(),
        approved_by: "operator-9".into(),
        occurred_at: 1_798_761_600,
    };

    let mut registry = AuditRegistry::new();
    if let Err(error) = registry.append(change) {
        eprintln!("change could not be recorded: {error:?}");
        std::process::exit(1);
    }
    if let Err(error) = registry.verify() {
        eprintln!("audit chain verification failed: {error:?}");
        std::process::exit(1);
    }
    println!(
        "Verified manufacturing audit events: {}",
        registry.events().len()
    );
    println!("Latest digest: {}", registry.events()[0].digest());
}
