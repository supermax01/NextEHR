use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub path: String,
    pub code: String,
    pub severity: ValidationSeverity,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationResult {
    pub valid: bool,
    pub profile: String,
    pub resource_type: String,
    pub issues: Vec<ValidationIssue>,
}

/// Deterministic US Core 6.1 structural & must-support validator.
pub fn validate_us_core_resource(raw: &Value) -> ValidationResult {
    let mut issues = Vec::new();
    let rtype = raw
        .get("resourceType")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown")
        .to_string();

    if rtype == "Unknown" {
        issues.push(ValidationIssue {
            path: "resourceType".into(),
            code: "FHIR-MISSING-RESOURCE-TYPE".into(),
            severity: ValidationSeverity::Error,
            message: "Missing required FHIR resourceType field.".into(),
        });
        return ValidationResult {
            valid: false,
            profile: "http://hl7.org/fhir/us/core/StructureDefinition/us-core".into(),
            resource_type: rtype,
            issues,
        };
    }

    if raw
        .get("modifierExtension")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        issues.push(ValidationIssue {
            path: "modifierExtension".into(),
            code: "NEXTEHR-MODIFIER-EXTENSION".into(),
            severity: ValidationSeverity::Error,
            message: "Resource carries unrecognized modifierExtension and will be quarantined by NextEHR compiler.".into(),
        });
    }

    let profile = match rtype.as_str() {
        "Patient" => {
            if !raw
                .get("name")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty())
            {
                issues.push(ValidationIssue {
                    path: "Patient.name".into(),
                    code: "US-CORE-1".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core Patient requires at least one Patient.name.".into(),
                });
            }
            if raw.get("gender").and_then(|v| v.as_str()).is_none() {
                issues.push(ValidationIssue {
                    path: "Patient.gender".into(),
                    code: "US-CORE-2".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core Patient requires Patient.gender.".into(),
                });
            }
            "http://hl7.org/fhir/us/core/StructureDefinition/us-core-patient"
        }
        "AllergyIntolerance" => {
            if raw.get("code").is_none() {
                issues.push(ValidationIssue {
                    path: "AllergyIntolerance.code".into(),
                    code: "US-CORE-ALLERGY-CODE".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core AllergyIntolerance requires code.".into(),
                });
            } else if !raw
                .pointer("/code/coding")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty())
            {
                issues.push(ValidationIssue {
                    path: "AllergyIntolerance.code.coding".into(),
                    code: "NEXTEHR-UNCODED-ALLERGY".into(),
                    severity: ValidationSeverity::Warning,
                    message: "Uncoded AllergyIntolerance.code; safety gate will treat cross-reactivity as Indeterminate.".into(),
                });
            }
            if raw.get("clinicalStatus").is_none() && raw.get("verificationStatus").is_none() {
                issues.push(ValidationIssue {
                    path: "AllergyIntolerance.clinicalStatus".into(),
                    code: "US-CORE-ALLERGY-STATUS".into(),
                    severity: ValidationSeverity::Warning,
                    message:
                        "US Core AllergyIntolerance expects clinicalStatus or verificationStatus."
                            .into(),
                });
            }
            "http://hl7.org/fhir/us/core/StructureDefinition/us-core-allergyintolerance"
        }
        "MedicationRequest" => {
            if raw.get("status").and_then(|v| v.as_str()).is_none() {
                issues.push(ValidationIssue {
                    path: "MedicationRequest.status".into(),
                    code: "US-CORE-MED-STATUS".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core MedicationRequest requires status.".into(),
                });
            }
            if raw.get("intent").and_then(|v| v.as_str()).is_none() {
                issues.push(ValidationIssue {
                    path: "MedicationRequest.intent".into(),
                    code: "US-CORE-MED-INTENT".into(),
                    severity: ValidationSeverity::Warning,
                    message: "US Core MedicationRequest requires intent (e.g. order/proposal)."
                        .into(),
                });
            }
            if raw.get("medicationCodeableConcept").is_none()
                && raw.get("medicationReference").is_none()
            {
                issues.push(ValidationIssue {
                    path: "MedicationRequest.medication[x]".into(),
                    code: "US-CORE-MED-CODE".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core MedicationRequest requires medicationCodeableConcept or medicationReference.".into(),
                });
            }
            if raw.get("subject").is_none() {
                issues.push(ValidationIssue {
                    path: "MedicationRequest.subject".into(),
                    code: "US-CORE-MED-SUBJECT".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core MedicationRequest requires subject reference.".into(),
                });
            }
            "http://hl7.org/fhir/us/core/StructureDefinition/us-core-medicationrequest"
        }
        "Condition" => {
            if raw.get("code").is_none() {
                issues.push(ValidationIssue {
                    path: "Condition.code".into(),
                    code: "US-CORE-COND-CODE".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core Condition requires Condition.code.".into(),
                });
            }
            if raw.get("subject").is_none() {
                issues.push(ValidationIssue {
                    path: "Condition.subject".into(),
                    code: "US-CORE-COND-SUBJECT".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core Condition requires Condition.subject.".into(),
                });
            }
            "http://hl7.org/fhir/us/core/StructureDefinition/us-core-condition"
        }
        "Observation" => {
            if raw.get("status").and_then(|v| v.as_str()).is_none() {
                issues.push(ValidationIssue {
                    path: "Observation.status".into(),
                    code: "US-CORE-OBS-STATUS".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core Observation requires status.".into(),
                });
            }
            if raw.get("code").is_none() {
                issues.push(ValidationIssue {
                    path: "Observation.code".into(),
                    code: "US-CORE-OBS-CODE".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core Observation requires LOINC Observation.code.".into(),
                });
            }
            if raw.get("valueQuantity").is_none()
                && raw.get("component").is_none()
                && raw.get("dataAbsentReason").is_none()
            {
                issues.push(ValidationIssue {
                    path: "Observation.value[x]".into(),
                    code: "US-CORE-OBS-VALUE".into(),
                    severity: ValidationSeverity::Warning,
                    message: "Observation lacks valueQuantity, component, or dataAbsentReason."
                        .into(),
                });
            }
            "http://hl7.org/fhir/us/core/StructureDefinition/us-core-observation-lab"
        }
        "DocumentReference" => {
            if raw.get("status").and_then(|v| v.as_str()).is_none() {
                issues.push(ValidationIssue {
                    path: "DocumentReference.status".into(),
                    code: "US-CORE-DOC-STATUS".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core DocumentReference requires status.".into(),
                });
            }
            if !raw
                .get("content")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty())
            {
                issues.push(ValidationIssue {
                    path: "DocumentReference.content".into(),
                    code: "US-CORE-DOC-CONTENT".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core DocumentReference requires at least one content attachment."
                        .into(),
                });
            }
            "http://hl7.org/fhir/us/core/StructureDefinition/us-core-documentreference"
        }
        "Immunization" => {
            match raw.get("status").and_then(|v| v.as_str()) {
                Some("completed" | "entered-in-error" | "not-done") => {}
                Some(other) => {
                    issues.push(ValidationIssue {
                        path: "Immunization.status".into(),
                        code: "US-CORE-IMM-STATUS-INVALID".into(),
                        severity: ValidationSeverity::Error,
                        message: format!(
                            "US Core Immunization status '{}' must be completed, entered-in-error, or not-done.",
                            other
                        ),
                    });
                }
                None => {
                    issues.push(ValidationIssue {
                        path: "Immunization.status".into(),
                        code: "US-CORE-IMM-STATUS".into(),
                        severity: ValidationSeverity::Error,
                        message: "US Core Immunization requires status.".into(),
                    });
                }
            }
            if raw.get("vaccineCode").is_none() {
                issues.push(ValidationIssue {
                    path: "Immunization.vaccineCode".into(),
                    code: "US-CORE-IMM-VACCINECODE".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core Immunization requires vaccineCode.".into(),
                });
            }
            if raw.get("patient").is_none() {
                issues.push(ValidationIssue {
                    path: "Immunization.patient".into(),
                    code: "US-CORE-IMM-PATIENT".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core Immunization requires patient reference.".into(),
                });
            }
            let has_occ_dt = raw
                .get("occurrenceDateTime")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty());
            let has_occ_str = raw
                .get("occurrenceString")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty());
            if !has_occ_dt && !has_occ_str {
                issues.push(ValidationIssue {
                    path: "Immunization.occurrence[x]".into(),
                    code: "US-CORE-IMM-OCCURRENCE".into(),
                    severity: ValidationSeverity::Error,
                    message:
                        "US Core Immunization requires occurrenceDateTime or occurrenceString."
                            .into(),
                });
            }
            "http://hl7.org/fhir/us/core/StructureDefinition/us-core-immunization"
        }
        "ServiceRequest" => {
            match raw.get("status").and_then(|v| v.as_str()) {
                Some(
                    "draft" | "active" | "on-hold" | "revoked" | "completed" | "entered-in-error"
                    | "unknown",
                ) => {}
                Some(other) => {
                    issues.push(ValidationIssue {
                        path: "ServiceRequest.status".into(),
                        code: "US-CORE-SR-STATUS-INVALID".into(),
                        severity: ValidationSeverity::Error,
                        message: format!(
                            "US Core ServiceRequest status '{}' must be draft, active, on-hold, revoked, completed, entered-in-error, or unknown.",
                            other
                        ),
                    });
                }
                None => {
                    issues.push(ValidationIssue {
                        path: "ServiceRequest.status".into(),
                        code: "US-CORE-SR-STATUS".into(),
                        severity: ValidationSeverity::Error,
                        message: "US Core ServiceRequest requires status.".into(),
                    });
                }
            }
            if raw
                .get("intent")
                .and_then(|v| v.as_str())
                .is_none_or(|s| s.trim().is_empty())
            {
                issues.push(ValidationIssue {
                    path: "ServiceRequest.intent".into(),
                    code: "US-CORE-SR-INTENT".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core ServiceRequest requires intent.".into(),
                });
            }
            if raw.get("code").is_none() {
                issues.push(ValidationIssue {
                    path: "ServiceRequest.code".into(),
                    code: "US-CORE-SR-CODE".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core ServiceRequest requires code.".into(),
                });
            }
            if raw.get("subject").is_none() {
                issues.push(ValidationIssue {
                    path: "ServiceRequest.subject".into(),
                    code: "US-CORE-SR-SUBJECT".into(),
                    severity: ValidationSeverity::Error,
                    message: "US Core ServiceRequest requires subject reference.".into(),
                });
            }
            "http://hl7.org/fhir/us/core/StructureDefinition/us-core-servicerequest"
        }
        _ => "http://hl7.org/fhir/StructureDefinition/DomainResource",
    };

    let valid = !issues
        .iter()
        .any(|i| i.severity == ValidationSeverity::Error);

    ValidationResult {
        valid,
        profile: profile.to_string(),
        resource_type: rtype,
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_us_core_immunization_and_servicerequest() {
        let valid_imm = json!({
            "resourceType": "Immunization",
            "id": "imm-1",
            "status": "completed",
            "vaccineCode": {
                "coding": [{ "system": "http://hl7.org/fhir/sid/cvx", "code": "216" }],
                "text": "PCV20"
            },
            "patient": { "reference": "Patient/p-1" },
            "occurrenceDateTime": "2026-12-01"
        });
        let r_imm = validate_us_core_resource(&valid_imm);
        assert!(r_imm.valid);
        assert_eq!(
            r_imm.profile,
            "http://hl7.org/fhir/us/core/StructureDefinition/us-core-immunization"
        );

        let invalid_imm = json!({
            "resourceType": "Immunization",
            "id": "imm-bad",
            "status": "draft"
        });
        assert!(!validate_us_core_resource(&invalid_imm).valid);

        let valid_sr = json!({
            "resourceType": "ServiceRequest",
            "id": "sr-1",
            "status": "active",
            "intent": "order",
            "code": { "text": "BMP" },
            "subject": { "reference": "Patient/p-1" }
        });
        let r_sr = validate_us_core_resource(&valid_sr);
        assert!(r_sr.valid);
        assert_eq!(
            r_sr.profile,
            "http://hl7.org/fhir/us/core/StructureDefinition/us-core-servicerequest"
        );

        let invalid_sr = json!({
            "resourceType": "ServiceRequest",
            "id": "sr-bad",
            "status": "bogus"
        });
        assert!(!validate_us_core_resource(&invalid_sr).valid);
    }
}
