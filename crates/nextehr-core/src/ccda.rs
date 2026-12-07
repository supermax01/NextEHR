use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const MAX_CCDA_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CcdaParseResult {
    pub bundle: Value,
    pub resource_counts: BTreeMap<String, usize>,
    pub warnings: Vec<String>,
}

fn code_system_uri(oid_or_sys: Option<&str>) -> &'static str {
    match oid_or_sys.unwrap_or("") {
        "2.16.840.1.113883.6.88" => "http://www.nlm.nih.gov/research/umls/rxnorm",
        "2.16.840.1.113883.6.96" => "http://snomed.info/sct",
        "2.16.840.1.113883.6.1" => "http://loinc.org",
        "2.16.840.1.113883.6.90" => "http://hl7.org/fhir/sid/icd-10-cm",
        _ => "urn:oid:hl7-ccda",
    }
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .trim()
        .to_string()
}

fn extract_attr(tag: &str, name: &str) -> Option<String> {
    let re = Regex::new(&format!(
        r#"\b{}\s*=\s*["']([^"']*)["']"#,
        regex::escape(name)
    ))
    .ok()?;
    re.captures(tag)
        .and_then(|c| c.get(1))
        .map(|m| xml_unescape(m.as_str()))
        .filter(|s| !s.is_empty())
}

fn format_hl7_date(raw: &str) -> Option<String> {
    let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 8 {
        Some(format!(
            "{}-{}-{}",
            &digits[0..4],
            &digits[4..6],
            &digits[6..8]
        ))
    } else {
        None
    }
}

fn format_hl7_datetime(raw: &str) -> Option<String> {
    let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 14 {
        Some(format!(
            "{}-{}-{}T{}:{}:{}Z",
            &digits[0..4],
            &digits[4..6],
            &digits[6..8],
            &digits[8..10],
            &digits[10..12],
            &digits[12..14]
        ))
    } else if digits.len() >= 8 {
        Some(format!(
            "{}-{}-{}T00:00:00Z",
            &digits[0..4],
            &digits[4..6],
            &digits[6..8]
        ))
    } else {
        None
    }
}

fn section_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)<section\b[^>]*>(.*?)</section>").expect("valid section regex")
    })
}

fn entry_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<entry\b[^>]*>(.*?)</entry>").expect("valid entry regex"))
}

/// Deterministically parses a bounded C-CDA R2.1 `<ClinicalDocument>` XML payload
/// into a FHIR R4 `Bundle` while failing closed on DTD/XXE declarations.
pub fn parse_ccda_to_fhir_bundle(xml: &str, patient_id: &str) -> Result<CcdaParseResult, String> {
    if xml.len() > MAX_CCDA_BYTES {
        return Err("C-CDA XML exceeds 2 MiB maximum size".to_string());
    }
    let lower = xml.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err("Rejected XML DTD/ENTITY declaration (XXE protection)".to_string());
    }
    if !lower.contains("<clinicaldocument") {
        return Err("Input XML does not appear to be an HL7 C-CDA <ClinicalDocument>".to_string());
    }

    let mut entries: Vec<Value> = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut warnings: Vec<String> = Vec::new();

    // 1. RecordTarget -> Patient
    let rec_re =
        Regex::new(r"(?s)<recordTarget\b[^>]*>(.*?)</recordTarget>").map_err(|e| e.to_string())?;
    if let Some(rt) = rec_re.captures(xml).and_then(|c| c.get(1)) {
        let rt_xml = rt.as_str();
        let given = Regex::new(r"(?s)<given\b[^>]*>(.*?)</given>")
            .ok()
            .and_then(|re| re.captures(rt_xml))
            .and_then(|c| c.get(1))
            .map(|m| xml_unescape(m.as_str()))
            .unwrap_or_default();
        let family = Regex::new(r"(?s)<family\b[^>]*>(.*?)</family>")
            .ok()
            .and_then(|re| re.captures(rt_xml))
            .and_then(|c| c.get(1))
            .map(|m| xml_unescape(m.as_str()))
            .unwrap_or_default();
        let full_name = format!("{} {}", given, family).trim().to_string();
        let gender = Regex::new(r"<administrativeGenderCode\b[^>]*/?>")
            .ok()
            .and_then(|re| re.find(rt_xml))
            .and_then(|m| extract_attr(m.as_str(), "code"))
            .map(|c| match c.to_ascii_uppercase().as_str() {
                "F" | "FEMALE" => "female",
                "M" | "MALE" => "male",
                _ => "unknown",
            })
            .unwrap_or("unknown");
        let birth_date = Regex::new(r"<birthTime\b[^>]*/?>")
            .ok()
            .and_then(|re| re.find(rt_xml))
            .and_then(|m| extract_attr(m.as_str(), "value"))
            .and_then(|v| format_hl7_date(&v));

        let mut patient_res = json!({
            "resourceType": "Patient",
            "id": patient_id,
            "gender": gender,
            "name": [{
                "text": if full_name.is_empty() { patient_id.to_string() } else { full_name }
            }]
        });
        if let Some(bd) = birth_date {
            patient_res["birthDate"] = json!(bd);
        }
        entries.push(json!({ "resource": patient_res }));
        *counts.entry("Patient".to_string()).or_insert(0) += 1;
    } else {
        warnings.push("No <recordTarget> patient demographic block found in C-CDA.".to_string());
    }

    let sec_code_re = Regex::new(r"<code\b[^>]*/?>").map_err(|e| e.to_string())?;
    let val_tag_re = Regex::new(r"<value\b[^>]*/?>").map_err(|e| e.to_string())?;
    let status_tag_re = Regex::new(r"<statusCode\b[^>]*/?>").map_err(|e| e.to_string())?;
    let eff_tag_re = Regex::new(r"<effectiveTime\b[^>]*/?>").map_err(|e| e.to_string())?;
    let dose_tag_re = Regex::new(r"<doseQuantity\b[^>]*/?>").map_err(|e| e.to_string())?;
    let mat_re = Regex::new(r"(?s)<manufacturedMaterial\b[^>]*>(.*?)</manufacturedMaterial>")
        .map_err(|e| e.to_string())?;
    let playing_re = Regex::new(r"(?s)<playingEntity\b[^>]*>(.*?)</playingEntity>")
        .map_err(|e| e.to_string())?;
    let obs_re =
        Regex::new(r"(?s)<observation\b[^>]*>(.*?)</observation>").map_err(|e| e.to_string())?;

    let mut seq = 0usize;
    for cap in section_regex().captures_iter(xml) {
        let sec = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let sec_code = sec_code_re
            .find(sec)
            .and_then(|m| extract_attr(m.as_str(), "code"))
            .unwrap_or_default();

        let kind = if sec_code == "48765-2" || sec.contains("2.16.840.1.113883.10.20.22.2.6") {
            "allergy"
        } else if sec_code == "10160-0" || sec.contains("2.16.840.1.113883.10.20.22.2.1") {
            "med"
        } else if sec_code == "11450-4" || sec.contains("2.16.840.1.113883.10.20.22.2.5") {
            "problem"
        } else if sec_code == "30954-2" || sec.contains("2.16.840.1.113883.10.20.22.2.3") {
            "result"
        } else {
            continue;
        };

        for ecap in entry_regex().captures_iter(sec) {
            let entry_xml = ecap.get(1).map(|m| m.as_str()).unwrap_or("");
            seq += 1;

            match kind {
                "allergy" => {
                    let target_xml = playing_re
                        .captures(entry_xml)
                        .and_then(|c| c.get(1))
                        .map(|m| m.as_str())
                        .unwrap_or(entry_xml);
                    let tag = sec_code_re
                        .find(target_xml)
                        .or_else(|| val_tag_re.find(entry_xml));
                    if let Some(t) = tag {
                        let code = extract_attr(t.as_str(), "code");
                        let display = extract_attr(t.as_str(), "displayName")
                            .unwrap_or_else(|| code.clone().unwrap_or_else(|| "Allergy".into()));
                        let sys =
                            code_system_uri(extract_attr(t.as_str(), "codeSystem").as_deref());
                        let mut coding = json!({ "system": sys, "display": display });
                        if let Some(c) = code {
                            coding["code"] = json!(c);
                        }
                        entries.push(json!({
                            "resource": {
                                "resourceType": "AllergyIntolerance",
                                "id": format!("ccda-al-{}", seq),
                                "clinicalStatus": { "coding": [{ "code": "active" }] },
                                "code": {
                                    "coding": [coding],
                                    "text": display
                                }
                            }
                        }));
                        *counts.entry("AllergyIntolerance".to_string()).or_insert(0) += 1;
                    }
                }
                "med" => {
                    let target_xml = mat_re
                        .captures(entry_xml)
                        .and_then(|c| c.get(1))
                        .map(|m| m.as_str())
                        .unwrap_or(entry_xml);
                    if let Some(t) = sec_code_re.find(target_xml) {
                        let code = extract_attr(t.as_str(), "code");
                        let display = extract_attr(t.as_str(), "displayName")
                            .unwrap_or_else(|| code.clone().unwrap_or_else(|| "Medication".into()));
                        let sys =
                            code_system_uri(extract_attr(t.as_str(), "codeSystem").as_deref());
                        let status = status_tag_re
                            .find(entry_xml)
                            .and_then(|m| extract_attr(m.as_str(), "code"))
                            .map(|s| match s.to_ascii_lowercase().as_str() {
                                "completed" | "aborted" => "stopped",
                                _ => "active",
                            })
                            .unwrap_or("active");
                        let mut coding = json!({ "system": sys, "display": display });
                        if let Some(c) = code {
                            coding["code"] = json!(c);
                        }
                        let mut med_res = json!({
                            "resourceType": "MedicationRequest",
                            "id": format!("ccda-med-{}", seq),
                            "status": status,
                            "medicationCodeableConcept": {
                                "coding": [coding],
                                "text": display
                            }
                        });
                        if let Some(dtag) = dose_tag_re.find(entry_xml)
                            && let Some(val) = extract_attr(dtag.as_str(), "value")
                                .and_then(|v| v.parse::<f64>().ok())
                        {
                            let unit = extract_attr(dtag.as_str(), "unit")
                                .unwrap_or_else(|| "mg".to_string());
                            med_res["dosageInstruction"] = json!([{
                                "text": format!("{} {}", val, unit),
                                "doseAndRate": [{ "doseQuantity": { "value": val, "unit": unit } }]
                            }]);
                        }
                        entries.push(json!({ "resource": med_res }));
                        *counts.entry("MedicationRequest".to_string()).or_insert(0) += 1;
                    }
                }
                "problem" => {
                    if let Some(t) = val_tag_re.find(entry_xml) {
                        let code = extract_attr(t.as_str(), "code");
                        let display = extract_attr(t.as_str(), "displayName")
                            .unwrap_or_else(|| code.clone().unwrap_or_else(|| "Condition".into()));
                        let sys =
                            code_system_uri(extract_attr(t.as_str(), "codeSystem").as_deref());
                        let mut coding = json!({ "system": sys, "display": display });
                        if let Some(c) = code {
                            coding["code"] = json!(c);
                        }
                        entries.push(json!({
                            "resource": {
                                "resourceType": "Condition",
                                "id": format!("ccda-cond-{}", seq),
                                "clinicalStatus": { "coding": [{ "code": "active" }] },
                                "code": {
                                    "coding": [coding],
                                    "text": display
                                }
                            }
                        }));
                        *counts.entry("Condition".to_string()).or_insert(0) += 1;
                    }
                }
                "result" => {
                    // Find component/observation tags with numeric values
                    let mut obs_seq = 0usize;
                    for ocap in obs_re.captures_iter(entry_xml) {
                        obs_seq += 1;
                        let oxml = ocap.get(1).map(|m| m.as_str()).unwrap_or("");
                        let Some(ctag) = sec_code_re.find(oxml) else {
                            continue;
                        };
                        let Some(vtag) = val_tag_re.find(oxml) else {
                            continue;
                        };
                        let Some(val) = extract_attr(vtag.as_str(), "value")
                            .and_then(|v| v.parse::<f64>().ok())
                        else {
                            continue;
                        };
                        let code = extract_attr(ctag.as_str(), "code");
                        let display = extract_attr(ctag.as_str(), "displayName")
                            .unwrap_or_else(|| code.clone().unwrap_or_else(|| "Lab".into()));
                        let unit = extract_attr(vtag.as_str(), "unit").unwrap_or_default();
                        let eff = eff_tag_re
                            .find(oxml)
                            .and_then(|m| extract_attr(m.as_str(), "value"))
                            .and_then(|v| format_hl7_datetime(&v));

                        let mut coding = json!({
                            "system": "http://loinc.org",
                            "display": display
                        });
                        if let Some(c) = code {
                            coding["code"] = json!(c);
                        }
                        let mut obs_res = json!({
                            "resourceType": "Observation",
                            "id": format!("ccda-obs-{}-{}", seq, obs_seq),
                            "status": "final",
                            "code": {
                                "coding": [coding],
                                "text": display
                            },
                            "valueQuantity": {
                                "value": val,
                                "unit": unit
                            }
                        });
                        if let Some(dt) = eff {
                            obs_res["effectiveDateTime"] = json!(dt);
                        }
                        entries.push(json!({ "resource": obs_res }));
                        *counts.entry("Observation".to_string()).or_insert(0) += 1;
                    }
                }
                _ => {}
            }
        }
    }

    if entries.is_empty() {
        return Err("No clinical entries could be extracted from C-CDA sections".to_string());
    }

    Ok(CcdaParseResult {
        bundle: json!({
            "resourceType": "Bundle",
            "type": "collection",
            "entry": entries
        }),
        resource_counts: counts,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_xxe_dtd_declarations() {
        let evil = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ClinicalDocument>&xxe;</ClinicalDocument>"#;
        let err = parse_ccda_to_fhir_bundle(evil, "p1").unwrap_err();
        assert!(err.contains("XXE"));
    }

    #[test]
    fn parses_ccda_sections_deterministically() {
        let xml = r#"
        <ClinicalDocument xmlns="urn:hl7-org:v3">
          <recordTarget><patientRole><patient>
            <name><given>Alice</given><family>Smith</family></name>
            <administrativeGenderCode code="F"/>
            <birthTime value="19600415"/>
          </patient></patientRole></recordTarget>
          <component><structuredBody>
            <component><section><code code="48765-2" codeSystem="2.16.840.1.113883.6.1"/>
              <entry><act><entryRelationship><observation><participant><participantRole><playingEntity>
                <code code="7980" displayName="Penicillin" codeSystem="2.16.840.1.113883.6.88"/>
              </playingEntity></participantRole></participant></observation></entryRelationship></act></entry>
            </section></component>
            <component><section><code code="10160-0" codeSystem="2.16.840.1.113883.6.1"/>
              <entry><substanceAdministration><statusCode code="active"/><doseQuantity value="5" unit="mg"/>
                <consumable><manufacturedProduct><manufacturedMaterial>
                  <code code="11289" displayName="Warfarin" codeSystem="2.16.840.1.113883.6.88"/>
                </manufacturedMaterial></manufacturedProduct></consumable>
              </substanceAdministration></entry>
            </section></component>
          </structuredBody></component>
        </ClinicalDocument>"#;
        let parsed = parse_ccda_to_fhir_bundle(xml, "p-alice").unwrap();
        assert_eq!(parsed.resource_counts.get("Patient"), Some(&1));
        assert_eq!(parsed.resource_counts.get("AllergyIntolerance"), Some(&1));
        assert_eq!(parsed.resource_counts.get("MedicationRequest"), Some(&1));
    }
}
