use crate::models::{Category, Finding, Severity, Smart, PATH_DEVICE};
use crate::{msg, tr};

fn health_label(h: &str) -> String {
    match h {
        "Healthy" => tr!("smart_healthy"),
        "Warning" => tr!("smart_warning"),
        "Unhealthy" => tr!("smart_unhealthy"),
        other => other.to_string(),
    }
}

fn errors(s: &Smart) -> i64 {
    s.read_errors.unwrap_or(0) + s.write_errors.unwrap_or(0)
}

pub fn smart_text(s: &Smart) -> String {
    if s.is_empty() {
        return tr!("smart_unavailable_usb");
    }
    let mut parts = Vec::new();
    if let Some(h) = s.health.as_deref().filter(|h| !h.is_empty()) {
        parts.push(health_label(h));
    }
    if let Some(t) = s.temperature {
        parts.push(format!("{} °C", t));
    }
    if let Some(w) = s.wear {
        parts.push(tr!("smart_wear", w));
    }
    if let Some(h) = s.power_on_hours {
        parts.push(tr!("smart_hours", h));
    }
    if errors(s) > 0 {
        parts.push(tr!("smart_errors", errors(s)));
    }
    if parts.is_empty() {
        tr!("smart_unavailable")
    } else {
        parts.join(" · ")
    }
}

pub fn smart_findings(s: &Smart) -> Vec<Finding> {
    let mut out = Vec::new();
    let f = |sev, text| Finding::new(sev, Category::DiskHealth, PATH_DEVICE, text);
    if let Some(h) = s
        .health
        .as_deref()
        .filter(|h| !h.is_empty() && *h != "Healthy")
    {
        let sev = if h == "Unhealthy" {
            Severity::Critical
        } else {
            Severity::Warning
        };
        out.push(f(sev, msg!("smart_state", health_label(h))));
    }
    if let Some(w) = s.wear.filter(|w| *w >= 80) {
        out.push(f(Severity::Warning, msg!("smart_high_wear", w)));
    }
    if errors(s) > 0 {
        out.push(f(Severity::Warning, msg!("smart_hw_errors", errors(s))));
    }
    if let Some(t) = s.temperature.filter(|t| *t >= 60) {
        out.push(f(Severity::Warning, msg!("smart_high_temp", t)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_and_text() {
        let ok = Smart {
            health: Some("Healthy".into()),
            temperature: Some(34),
            wear: Some(3),
            ..Default::default()
        };
        assert!(smart_findings(&ok).is_empty());
        let bad = Smart {
            health: Some("Unhealthy".into()),
            wear: Some(92),
            read_errors: Some(2),
            temperature: Some(65),
            ..Default::default()
        };
        let f = smart_findings(&bad);
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f.len(), 4);
        assert!(smart_text(&Smart::default()).contains("Non disponible"));
        assert!(smart_text(&ok).contains("34 °C"));
    }
}
