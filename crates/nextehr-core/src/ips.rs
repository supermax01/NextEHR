use crate::compiler::{AllergyStatus, CompiledChart};
use crate::consent::AuthorizedSnapshot;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

/// Regional interoperability profile packs built atop HL7 International Patient Summary (ISO 27269).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CountryPack {
    UsCore,
    IndiaAbdm,
    EuEhds,
}

impl CountryPack {
    pub fn from_str_param(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "india_abdm" | "abdm" | "in" => Self::IndiaAbdm,
            "eu_ehds" | "ehds" | "eu" => Self::EuEhds,
            _ => Self::UsCore,
        }
    }

    pub fn profile_uri(&self) -> &'static str {
        match self {
            Self::UsCore => "http://hl7.org/fhir/uv/ips/StructureDefinition/Bundle-uv-ips",
            Self::IndiaAbdm => {
                "https://nrces.in/ndhm/fhir/r4/StructureDefinition/PatientSummaryBundle"
            }
            Self::EuEhds => "http://hl7.eu/fhir/eps/StructureDefinition/bundle-eu-eps",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::UsCore => "US Core + HL7 IPS (ISO 27269)",
            Self::IndiaAbdm => "India ABDM IN-PS v7 + IPS",
            Self::EuEhds => "EU EHDS European Patient Summary",
        }
    }
}

/// Generates an HL7 International Patient Summary (ISO 27269) FHIR R4 Document Bundle
/// strictly from an `AuthorizedSnapshot` + `CompiledChart` (so consent segmentation is respected!).
pub fn generate_ips_bundle(
    snapshot: &AuthorizedSnapshot,
    chart: &CompiledChart,
    pack: CountryPack,
) -> Value {
    let bundle_id = format!("ips-{}", Uuid::new_v4());
    let comp_id = format!("comp-{}", Uuid::new_v4());
    let now = Utc::now().to_rfc3339();

    let allergy_refs: Vec<Value> = chart
        .safety_banner
        .allergies
        .iter()
        .map(|a| json!({ "reference": format!("AllergyIntolerance/{}", a.provenance.resource_id) }))
        .collect();
    let med_refs: Vec<Value> = chart
        .active_medications
        .iter()
        .filter_map(|m| m.provenances.first())
        .map(|p| json!({ "reference": format!("{}/{}", p.resource_type, p.resource_id) }))
        .collect();
    let cond_refs: Vec<Value> = chart
        .conditions
        .iter()
        .filter_map(|c| c.provenances.first())
        .map(|p| json!({ "reference": format!("Condition/{}", p.resource_id) }))
        .collect();
    let lab_refs: Vec<Value> = chart
        .lab_trends
        .iter()
        .filter_map(|l| l.latest_any.as_ref())
        .map(|pt| json!({ "reference": format!("Observation/{}", pt.provenance.resource_id) }))
        .collect();

    let has_part2_notice = chart
        .notices
        .iter()
        .any(|n| n.code == "42_CFR_PART_2_REDISCLOSURE");
    let confidentiality = if has_part2_notice { "R" } else { "N" };
    let notice_divs: Vec<String> = chart
        .notices
        .iter()
        .map(|n| format!("<li>[{}] {}</li>", n.code, n.text))
        .collect();

    let composition = json!({
        "resourceType": "Composition",
        "id": comp_id,
        "status": "final",
        "type": {
            "coding": [{
                "system": "http://loinc.org",
                "code": "60591-5",
                "display": "Patient summary Document"
            }]
        },
        "subject": { "reference": format!("Patient/{}", chart.patient_id) },
        "date": now,
        "author": [{ "display": "NextEHR Headless Clinical OS" }],
        "title": format!("International Patient Summary — {}", pack.label()),
        "confidentiality": confidentiality,
        "section": [
            {
                "title": "Allergies and Intolerances",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "48765-2", "display": "Allergies and adverse reactions Document" }] },
                "text": {
                    "status": "generated",
                    "div": format!("<div xmlns=\"http://www.w3.org/1999/xhtml\">Allergy Status: {:?}{}</div>", match chart.safety_banner.allergy_status {
                        AllergyStatus::KnownAllergies => "Known Allergies",
                        AllergyStatus::NkdaDocumented => "NKDA Documented",
                        AllergyStatus::UnknownNoData => "Unknown"
                    }, if notice_divs.is_empty() { String::new() } else { format!("<ul>{}</ul>", notice_divs.join("")) })
                },
                "entry": allergy_refs
            },
            {
                "title": "Medication Summary",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "10160-0", "display": "History of Medication use Narrative" }] },
                "entry": med_refs
            },
            {
                "title": "Problem List",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "11450-4", "display": "Problem list - Reported" }] },
                "entry": cond_refs
            },
            {
                "title": "Results",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "30954-2", "display": "Relevant diagnostic tests/laboratory data Narrative" }] },
                "entry": lab_refs
            },
            {
                "title": "Consent & Disclosure Notices",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "57016-8", "display": "Privacy policy acknowledgment Document" }] },
                "text": {
                    "status": "generated",
                    "div": format!(
                        "<div xmlns=\"http://www.w3.org/1999/xhtml\">Completeness: {:?}<ul>{}</ul></div>",
                        chart.completeness,
                        notice_divs.join("")
                    )
                }
            }
        ]
    });

    let mut entries = vec![json!({
        "fullUrl": format!("urn:uuid:{}", comp_id),
        "resource": composition
    })];

    for env in snapshot.envelopes() {
        entries.push(json!({
            "fullUrl": format!("{}/{}", env.resource_type, env.resource_id),
            "resource": env.raw_json
        }));
    }

    let security_meta = if has_part2_notice {
        json!([
            { "system": "http://terminology.hl7.org/CodeSystem/v3-Confidentiality", "code": "R", "display": "restricted" },
            { "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode", "code": "42CFRPart2", "display": "42 CFR Part 2 protected" }
        ])
    } else {
        json!([])
    };

    json!({
        "resourceType": "Bundle",
        "id": bundle_id,
        "meta": {
            "profile": [pack.profile_uri()],
            "lastUpdated": now,
            "security": security_meta
        },
        "identifier": {
            "system": "https://nextehr.org/ips",
            "value": bundle_id
        },
        "type": "document",
        "timestamp": now,
        "entry": entries
    })
}

/// Extracts clinical resource payloads from an IPS Document Bundle (skipping the wrapper Composition).
pub fn extract_ips_entries(bundle: &Value) -> Result<Vec<Value>, String> {
    if bundle.get("resourceType").and_then(|v| v.as_str()) != Some("Bundle") {
        return Err("Expected FHIR resourceType 'Bundle'".to_string());
    }
    let entries = bundle
        .get("entry")
        .and_then(|e| e.as_array())
        .ok_or_else(|| "IPS Bundle missing entry[]".to_string())?;

    let mut resources = Vec::new();
    for entry in entries {
        let Some(res) = entry.get("resource") else {
            continue;
        };
        let rtype = res
            .get("resourceType")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if rtype == "Composition" || rtype.is_empty() {
            continue;
        }
        resources.push(res.clone());
    }
    Ok(resources)
}
