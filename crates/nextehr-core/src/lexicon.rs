use crate::fhir::{SensitivityTag, sha256_hex};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrugClass {
    Penicillin,
    Cephalosporin,
    Carbapenem,
    SulfonamideAntibiotic,
    Macrolide,
    VitaminKAntagonist,
    Doac,
    Antiplatelet,
    Nsaid,
    Biguanide,
    AceInhibitor,
    Arb,
    Arni,
    PotassiumSparingDiuretic,
    PotassiumSupplement,
    Ssri,
    MaoInhibitor,
    OpioidAnalgesic,
    OpioidPartialAgonistSud,
    OpioidAntagonist,
    AtypicalAntipsychotic,
    AntiretroviralPrep,
    Gabapentinoid,
    Glycopeptide,
    BetaBlocker,
    NonSelectiveBetaBlocker,
    Statin,
    LoopDiuretic,
    Sglt2Inhibitor,
    Fluoroquinolone,
    Aminoglycoside,
    CardiacGlycoside,
    Antiarrhythmic,
    MoodStabilizerLithium,
    Sulfonylurea,
    Benzodiazepine,
    XanthineOxidaseInhibitor,
    Antimetabolite,
    ThiazideDiuretic,
    CalciumChannelBlocker,
    ProtonPumpInhibitor,
    Insulin,
    Acetaminophen,
    Antiemetic5Ht3,
    TypicalAntipsychotic,
    AnticonvulsantTeratogen,
    Retinoid,
    BetaLactamaseInhibitor,
    FirstGenAntihistamine,
    TricyclicAntidepressant,
    ZDrugHypnotic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QtcRisk {
    None,
    Conditional,
    KnownHighRisk,
}

/// Beta-lactam R1 side-chain homology groups for true clinical cross-reactivity
/// instead of blanket cephalosporin alert fatigue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BetaLactamR1Group {
    BenzylPenicillinCore,
    AminoPenicillinR1, // Amoxicillin, Ampicillin <-> Cephalexin, Cefadroxil
    UreidoPenicillinR1,
    CefazolinR1,
    ThirdGenMethoxyiminoR1, // Ceftriaxone, Cefotaxime (low/negligible penicillin cross-reactivity)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenalClearanceRule {
    None,
    MetforminEgfr {
        block_egfr_lt: u32,
        warn_egfr_lt: u32,
    },
    CrClAdjusted {
        warn_crcl_lt: u32,
        block_crcl_lt: u32,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct DrugEntry {
    pub rxnorm: &'static str,
    pub generic_name: &'static str,
    pub aliases: &'static [&'static str],
    pub classes: &'static [DrugClass],
    pub beta_lactam_r1: Option<BetaLactamR1Group>,
    pub max_daily_dose_mg: Option<f64>,
    pub renal_rule: RenalClearanceRule,
    pub high_interaction_risk: bool,
    pub inferred_sensitivity: Option<SensitivityTag>,
    pub qtc_risk: QtcRisk,
    pub teratogenic_in_pregnancy: bool,
    pub pediatric_min_age_years: Option<f64>,
    pub pediatric_max_mg_per_kg_day: Option<f64>,
    pub beers_geriatric_avoid: Option<&'static str>,
    pub hepatic_contraindicated: bool,
    pub lactation_contraindicated: bool,
    pub mme_conversion_factor: Option<f64>,
    pub acb_score: u8,
}

#[derive(Debug, Clone)]
pub struct ComboProduct {
    pub rxnorm_codes: &'static [&'static str],
    pub aliases: &'static [&'static str],
    pub ingredient_rxnorms: &'static [&'static str],
    pub acetaminophen_mg_per_unit: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalyteKind {
    Creatinine,
    Egfr,
    Hba1c,
    Potassium,
    Sodium,
    Platelets,
    Inr,
    Glucose,
    Weight,
    SystolicBp,
    DiastolicBp,
    HivViralLoad,
    BetaHcg,
    Alt,
    Ast,
    Bilirubin,
    HeartRate,
    Spo2,
    Temperature,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoincAnalyte {
    pub loinc: &'static str,
    pub display: &'static str,
    pub kind: AnalyteKind,
    pub canonical_unit: &'static str,
    /// Molar mass in g/mol when converting between mg/dL (or g/dL) and mmol/L (or umol/L).
    pub molar_mass_g_per_mol: Option<f64>,
    pub ref_low: Option<f64>,
    pub ref_high: Option<f64>,
    pub inferred_sensitivity: Option<SensitivityTag>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminologyManifest {
    pub pack_id: String,
    pub version: String,
    pub dataset_sha256: String,
    pub drug_count: usize,
    pub combo_count: usize,
    pub analyte_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalDrugOverlay {
    pub rxnorm: String,
    pub generic_name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub classes: Vec<DrugClass>,
    #[serde(default)]
    pub max_daily_dose_mg: Option<f64>,
    #[serde(default)]
    pub high_interaction_risk: bool,
    #[serde(default = "default_qtc_none")]
    pub qtc_risk: QtcRisk,
    #[serde(default)]
    pub teratogenic_in_pregnancy: bool,
    #[serde(default)]
    pub hepatic_contraindicated: bool,
    #[serde(default)]
    pub beers_geriatric_avoid: Option<String>,
    #[serde(default)]
    pub pediatric_min_age_years: Option<f64>,
    #[serde(default)]
    pub pediatric_max_mg_per_kg_day: Option<f64>,
}

fn default_qtc_none() -> QtcRisk {
    QtcRisk::None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalTerminologyPack {
    pub pack_id: String,
    pub version: String,
    #[serde(default)]
    pub drugs: Vec<ExternalDrugOverlay>,
}

#[derive(Debug, Clone)]
pub struct ClinicalLexicon {
    pub drugs: &'static [DrugEntry],
    pub combos: &'static [ComboProduct],
    pub analytes: &'static [LoincAnalyte],
    pub overlay_pack_id: String,
    pub overlay_version: String,
    pub overlay_drugs: Vec<ExternalDrugOverlay>,
}

impl Default for ClinicalLexicon {
    fn default() -> Self {
        Self {
            drugs: DRUG_TABLE,
            combos: COMBO_TABLE,
            analytes: LOINC_TABLE,
            overlay_pack_id: "nextehr-builtin-core".to_string(),
            overlay_version: env!("CARGO_PKG_VERSION").to_string(),
            overlay_drugs: Vec::new(),
        }
    }
}

impl ClinicalLexicon {
    pub fn manifest(&self) -> TerminologyManifest {
        let mut digest_input = format!(
            "{}|{}|{}|{}|{}\n",
            self.overlay_pack_id,
            self.overlay_version,
            self.drugs.len(),
            self.combos.len(),
            self.analytes.len()
        );
        for d in self.drugs {
            digest_input.push_str(d.rxnorm);
            digest_input.push(':');
            digest_input.push_str(d.generic_name);
            digest_input.push(';');
        }
        for c in self.combos {
            for code in c.rxnorm_codes {
                digest_input.push_str(code);
                digest_input.push(',');
            }
            digest_input.push(';');
        }
        for a in self.analytes {
            digest_input.push_str(a.loinc);
            digest_input.push(';');
        }
        if !self.overlay_drugs.is_empty()
            && let Ok(overlay_json) = serde_json::to_string(&self.overlay_drugs)
        {
            digest_input.push_str(&overlay_json);
        }
        TerminologyManifest {
            pack_id: self.overlay_pack_id.clone(),
            version: self.overlay_version.clone(),
            dataset_sha256: sha256_hex(digest_input.as_bytes()),
            drug_count: self.drugs.len() + self.overlay_drugs.len(),
            combo_count: self.combos.len(),
            analyte_count: self.analytes.len(),
        }
    }

    pub fn with_overlay_json(&self, json: &str) -> Result<Self, String> {
        let pack: ExternalTerminologyPack = serde_json::from_str(json)
            .map_err(|e| format!("Invalid terminology pack JSON: {}", e))?;
        if pack.pack_id.trim().is_empty() || pack.version.trim().is_empty() {
            return Err("Terminology pack must include non-empty pack_id and version".to_string());
        }
        if pack.drugs.len() > 5000 {
            return Err("Terminology pack exceeds 5000 overlay entries".to_string());
        }
        for d in &pack.drugs {
            if d.rxnorm.trim().is_empty() || d.generic_name.trim().is_empty() {
                return Err("Every overlay drug requires rxnorm and generic_name".to_string());
            }
        }
        let mut next = self.clone();
        next.overlay_pack_id = pack.pack_id;
        next.overlay_version = pack.version;
        next.overlay_drugs = pack.drugs;
        Ok(next)
    }

    pub fn with_verified_overlay_json(
        &self,
        pack_json: &str,
        expected_sha256: &str,
    ) -> Result<Self, String> {
        let expected = expected_sha256.trim();
        let actual = sha256_hex(pack_json.as_bytes());
        if expected.is_empty() || !actual.eq_ignore_ascii_case(expected) {
            return Err(format!(
                "Terminology overlay SHA-256 mismatch: expected {}, got {}",
                expected, actual
            ));
        }
        self.with_overlay_json(pack_json)
    }

    pub fn lookup_overlay_drug(
        &self,
        rxnorm: Option<&str>,
        text: &str,
    ) -> Option<&ExternalDrugOverlay> {
        if let Some(code) = rxnorm {
            let trimmed = code.trim();
            if !trimmed.is_empty()
                && let Some(entry) = self.overlay_drugs.iter().find(|d| d.rxnorm == trimmed)
            {
                return Some(entry);
            }
        }
        let lower = text.to_lowercase();
        self.overlay_drugs.iter().find(|d| {
            Self::matches_term(&lower, &d.generic_name.to_lowercase())
                || d.aliases
                    .iter()
                    .any(|a| Self::matches_term(&lower, &a.to_lowercase()))
        })
    }

    pub fn matches_term(haystack_lower: &str, needle_lower: &str) -> bool {
        if needle_lower.is_empty() {
            return false;
        }
        let mut search_from = 0usize;
        while let Some(rel) = haystack_lower[search_from..].find(needle_lower) {
            let start = search_from + rel;
            let end = start + needle_lower.len();
            let left_ok = start == 0
                || !haystack_lower[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric());
            let right_ok = end == haystack_lower.len()
                || !haystack_lower[end..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric());
            if left_ok && right_ok {
                return true;
            }
            let step = haystack_lower[start..]
                .chars()
                .next()
                .map(|c| c.len_utf8())
                .unwrap_or(1);
            search_from = start + step;
        }
        false
    }

    fn find_combo(&self, rxnorm: Option<&str>, text: &str) -> Option<&'static ComboProduct> {
        if let Some(code) = rxnorm {
            let trimmed = code.trim();
            if !trimmed.is_empty()
                && let Some(c) = self
                    .combos
                    .iter()
                    .find(|c| c.rxnorm_codes.contains(&trimmed))
            {
                return Some(c);
            }
        }
        let lower = text.to_lowercase();
        self.combos.iter().find(|c| {
            c.aliases
                .iter()
                .any(|alias| Self::matches_term(&lower, alias))
        })
    }

    /// Resolves single or multi-ingredient (SCD/SBD/MIN) medication products into individual
    /// `DrugEntry` components so allergy, DDI, Part 2 sensitivity, renal, QTc, pregnancy,
    /// and cumulative acetaminophen dose rules check every active ingredient.
    pub fn lookup_drug_components(
        &self,
        rxnorm: Option<&str>,
        text: &str,
    ) -> Vec<&'static DrugEntry> {
        if let Some(combo) = self.find_combo(rxnorm, text) {
            let resolved: Vec<&'static DrugEntry> = combo
                .ingredient_rxnorms
                .iter()
                .filter_map(|irx| self.drugs.iter().find(|d| d.rxnorm == *irx))
                .collect();
            if !resolved.is_empty() {
                return resolved;
            }
        }
        if let Some(code) = rxnorm {
            let trimmed = code.trim();
            if !trimmed.is_empty()
                && let Some(entry) = self.drugs.iter().find(|d| d.rxnorm == trimmed)
            {
                return vec![entry];
            }
        }
        let lower = text.to_lowercase();
        if let Some(single) = self.drugs.iter().find(|d| {
            Self::matches_term(&lower, d.generic_name)
                || d.aliases
                    .iter()
                    .any(|alias| Self::matches_term(&lower, alias))
        }) {
            return vec![single];
        }
        Vec::new()
    }

    pub fn combo_acetaminophen_mg_per_unit(&self, rxnorm: Option<&str>, text: &str) -> Option<f64> {
        self.find_combo(rxnorm, text)
            .and_then(|c| c.acetaminophen_mg_per_unit)
    }

    pub fn lookup_drug(&self, rxnorm: Option<&str>, text: &str) -> Option<&'static DrugEntry> {
        self.lookup_drug_components(rxnorm, text).into_iter().next()
    }

    /// Returns all inferred sensitivity tags for sensitive medications mentioned in free text.
    pub fn inferred_sensitivities_in_text(&self, text: &str) -> Vec<crate::fhir::SensitivityTag> {
        let lower = text.to_lowercase();
        self.drugs
            .iter()
            .filter_map(|d| {
                let tag = d.inferred_sensitivity?;
                if Self::matches_term(&lower, d.generic_name)
                    || d.aliases
                        .iter()
                        .any(|alias| Self::matches_term(&lower, alias))
                {
                    Some(tag)
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn lookup_analyte(&self, loinc: Option<&str>, text: &str) -> Option<&'static LoincAnalyte> {
        if let Some(code) = loinc {
            let trimmed = code.trim();
            if !trimmed.is_empty()
                && let Some(entry) = self.analytes.iter().find(|a| a.loinc == trimmed)
            {
                return Some(entry);
            }
        }
        let lower = text.to_lowercase();
        self.analytes
            .iter()
            .find(|a| Self::matches_term(&lower, &a.display.to_lowercase()))
    }

    /// Converts numeric lab/vital measurements into the analyte's canonical UCUM unit
    /// using analyte-specific molar mass when converting mass <-> molar concentrations.
    pub fn normalize_quantity(
        &self,
        analyte: &LoincAnalyte,
        value: f64,
        raw_unit: &str,
    ) -> Option<(f64, String)> {
        let u = raw_unit.trim();
        if u.eq_ignore_ascii_case(analyte.canonical_unit)
            || (analyte.canonical_unit == "%" && (u == "%" || u.eq_ignore_ascii_case("percent")))
        {
            return Some((round2(value), analyte.canonical_unit.to_string()));
        }

        match (analyte.kind, analyte.molar_mass_g_per_mol) {
            // Creatinine canonical: mg/dL. 1 mg/dL = 10 mg/L = (10 / 113.12) mmol/L = 88.40 umol/L
            (AnalyteKind::Creatinine, Some(mm)) => {
                if u.eq_ignore_ascii_case("umol/L") || u.eq_ignore_ascii_case("µmol/L") {
                    let mg_dl = (value / 1000.0) * mm / 10.0;
                    Some((round2(mg_dl), "mg/dL".to_string()))
                } else if u.eq_ignore_ascii_case("mmol/L") {
                    let mg_dl = value * mm / 10.0;
                    Some((round2(mg_dl), "mg/dL".to_string()))
                } else {
                    None
                }
            }
            // Glucose canonical: mg/dL
            (AnalyteKind::Glucose, Some(mm)) => {
                if u.eq_ignore_ascii_case("mmol/L") {
                    let mg_dl = value * mm / 10.0;
                    Some((round2(mg_dl), "mg/dL".to_string()))
                } else {
                    None
                }
            }
            // Potassium & Sodium canonical: mmol/L (equivalent to mEq/L for univalent K+/Na+)
            (AnalyteKind::Potassium | AnalyteKind::Sodium, _) => {
                if u.eq_ignore_ascii_case("mEq/L") || u.eq_ignore_ascii_case("meq/l") {
                    Some((round2(value), "mmol/L".to_string()))
                } else {
                    None
                }
            }
            // Platelets canonical: 10*3/uL (numerically equivalent to 10^9/L and K/uL)
            (AnalyteKind::Platelets, _) => {
                let norm = u.to_ascii_lowercase();
                if matches!(
                    norm.as_str(),
                    "10^3/ul" | "k/ul" | "x10^3/ul" | "10*9/l" | "10^9/l"
                ) {
                    Some((round2(value), "10*3/uL".to_string()))
                } else {
                    None
                }
            }
            // Blood pressure UCUM mm[Hg] -> mmHg
            (AnalyteKind::SystolicBp | AnalyteKind::DiastolicBp, _) => {
                if u.eq_ignore_ascii_case("mm[Hg]") {
                    Some((round2(value), "mmHg".to_string()))
                } else {
                    None
                }
            }
            // Weight canonical: kg
            (AnalyteKind::Weight, _) => {
                if u.eq_ignore_ascii_case("[lb_av]")
                    || u.eq_ignore_ascii_case("lb")
                    || u.eq_ignore_ascii_case("lbs")
                {
                    Some((round2(value * 0.45359237), "kg".to_string()))
                } else if u.eq_ignore_ascii_case("g") {
                    Some((round2(value / 1000.0), "kg".to_string()))
                } else {
                    None
                }
            }
            // eGFR variants (require indexed /1.73m2 UCUM representation)
            (AnalyteKind::Egfr, _) => {
                let norm = u.trim().to_ascii_lowercase();
                if matches!(
                    norm.as_str(),
                    "ml/min/1.73m2" | "ml/min/1.73 m2" | "ml/min/{1.73_m2}"
                ) {
                    Some((round2(value), "mL/min/1.73m2".to_string()))
                } else {
                    None
                }
            }
            (AnalyteKind::Inr, _) if u.is_empty() || u == "{INR}" || u == "1" => {
                Some((round2(value), "{INR}".to_string()))
            }
            // Heart rate canonical: /min
            (AnalyteKind::HeartRate, _) => {
                let norm = u.to_ascii_lowercase();
                if matches!(
                    norm.as_str(),
                    "{beats}/min" | "{beat}/min" | "beats/min" | "bpm" | "1/min" | "/min"
                ) {
                    Some((round2(value), "/min".to_string()))
                } else {
                    None
                }
            }
            // SpO2 canonical: % (fast path covers "%"/"percent"); accept "%{O2}" and "% O2"
            (AnalyteKind::Spo2, _) => {
                let norm = u.to_ascii_lowercase().replace(' ', "");
                if matches!(norm.as_str(), "%{o2}" | "%o2" | "%sat") {
                    Some((round2(value), "%".to_string()))
                } else {
                    None
                }
            }
            // Temperature canonical: Cel; Fahrenheit converted (v - 32) * 5 / 9
            (AnalyteKind::Temperature, _) => {
                let norm = u.to_ascii_lowercase();
                match norm.as_str() {
                    "c" | "°c" | "degc" | "deg c" | "celsius" | "cel" => {
                        Some((round2(value), "Cel".to_string()))
                    }
                    "[degf]" | "degf" | "deg f" | "°f" | "f" | "fahrenheit" => {
                        Some((round2((value - 32.0) * 5.0 / 9.0), "Cel".to_string()))
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BiologicalSex {
    Female,
    Male,
}

/// Race-free CKD-EPI 2021 creatinine-based eGFR equation (mL/min/1.73m²).
/// Used for BSA-indexed rules such as Metformin initiation/contraindication.
pub fn calc_egfr_ckd_epi_2021(scr_mg_dl: f64, age_years: f64, sex: BiologicalSex) -> Option<f64> {
    if scr_mg_dl <= 0.0 || age_years <= 0.0 {
        return None;
    }
    let (kappa, alpha, sex_factor) = match sex {
        BiologicalSex::Female => (0.7, -0.241, 1.012),
        BiologicalSex::Male => (0.9, -0.302, 1.0),
    };
    let ratio = scr_mg_dl / kappa;
    let min_part = ratio.min(1.0).powf(alpha);
    let max_part = ratio.max(1.0).powf(-1.200);
    let age_part = 0.9938_f64.powf(age_years);
    Some(round2(142.0 * min_part * max_part * age_part * sex_factor))
}

/// Unindexed Cockcroft-Gault Creatinine Clearance (mL/min).
/// Required for DOACs (Apixaban/Rivaroxaban) and renally cleared antibiotics (Vancomycin)
/// where FDA drug labels use CrCl rather than BSA-indexed eGFR.
pub fn calc_crcl_cockcroft_gault(
    scr_mg_dl: f64,
    age_years: f64,
    weight_kg: f64,
    sex: BiologicalSex,
) -> Option<f64> {
    if scr_mg_dl <= 0.0 || age_years <= 0.0 || weight_kg <= 0.0 {
        return None;
    }
    let sex_factor = match sex {
        BiologicalSex::Female => 0.85,
        BiologicalSex::Male => 1.0,
    };
    let crcl = ((140.0 - age_years) * weight_kg / (72.0 * scr_mg_dl)) * sex_factor;
    Some(round2(crcl))
}

static DRUG_TABLE: &[DrugEntry] = &[
    DrugEntry {
        rxnorm: "7980",
        generic_name: "penicillin",
        aliases: &["penicillin g", "penicillin v", "pcn"],
        classes: &[DrugClass::Penicillin],
        beta_lactam_r1: Some(BetaLactamR1Group::BenzylPenicillinCore),
        max_daily_dose_mg: Some(24000.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "723",
        generic_name: "amoxicillin",
        aliases: &["augmentin", "amoxil", "amoxicillin-clavulanate"],
        classes: &[DrugClass::Penicillin],
        beta_lactam_r1: Some(BetaLactamR1Group::AminoPenicillinR1),
        max_daily_dose_mg: Some(3000.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 10,
        },
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: Some(90.0),
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "733",
        generic_name: "ampicillin",
        aliases: &["unasyn"],
        classes: &[DrugClass::Penicillin],
        beta_lactam_r1: Some(BetaLactamR1Group::AminoPenicillinR1),
        max_daily_dose_mg: Some(12000.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 10,
        },
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "8339",
        generic_name: "piperacillin",
        aliases: &[
            "zosyn",
            "piperacillin-tazobactam",
            "piperacillin tazobactam",
        ],
        classes: &[DrugClass::Penicillin],
        beta_lactam_r1: Some(BetaLactamR1Group::UreidoPenicillinR1),
        max_daily_dose_mg: Some(18000.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 40,
            block_crcl_lt: 10,
        },
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "2231",
        generic_name: "cephalexin",
        aliases: &["keflex"],
        classes: &[DrugClass::Cephalosporin],
        beta_lactam_r1: Some(BetaLactamR1Group::AminoPenicillinR1),
        max_daily_dose_mg: Some(4000.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 10,
        },
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "2193",
        generic_name: "ceftriaxone",
        aliases: &["rocephin"],
        classes: &[DrugClass::Cephalosporin],
        beta_lactam_r1: Some(BetaLactamR1Group::ThirdGenMethoxyiminoR1),
        max_daily_dose_mg: Some(4000.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "18631",
        generic_name: "azithromycin",
        aliases: &["zithromax", "z-pak"],
        classes: &[DrugClass::Macrolide],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(500.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::KnownHighRisk,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "11289",
        generic_name: "warfarin",
        aliases: &["coumadin", "jantoven"],
        classes: &[DrugClass::VitaminKAntagonist],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(15.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 1,
    },
    DrugEntry {
        rxnorm: "1364430",
        generic_name: "apixaban",
        aliases: &["eliquis"],
        classes: &[DrugClass::Doac],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(20.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "1114195",
        generic_name: "rivaroxaban",
        aliases: &["xarelto"],
        classes: &[DrugClass::Doac],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(30.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "5640",
        generic_name: "ibuprofen",
        aliases: &["advil", "motrin"],
        classes: &[DrugClass::Nsaid],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(3200.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 60,
            block_crcl_lt: 30,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: Some(
            "Chronic oral NSAID increases GI bleed, AKI, and heart failure risk in adults >= 65y (AGS Beers)",
        ),
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "7258",
        generic_name: "naproxen",
        aliases: &["aleve", "naprosyn"],
        classes: &[DrugClass::Nsaid],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(1500.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 60,
            block_crcl_lt: 30,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: Some(
            "Chronic oral NSAID increases GI bleed, AKI, and heart failure risk in adults >= 65y (AGS Beers)",
        ),
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "35827",
        generic_name: "ketorolac",
        aliases: &["toradol"],
        classes: &[DrugClass::Nsaid],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(40.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 60,
            block_crcl_lt: 30,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: Some(
            "Ketorolac carries severe GI bleed/AKI risk in adults >= 65y (AGS Beers)",
        ),
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "1191",
        generic_name: "aspirin",
        aliases: &["asa", "ecotrin"],
        classes: &[DrugClass::Antiplatelet],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(4000.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: Some(18.0),
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "6809",
        generic_name: "metformin",
        aliases: &["glucophage", "metformin er"],
        classes: &[DrugClass::Biguanide],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(2550.0),
        renal_rule: RenalClearanceRule::MetforminEgfr {
            block_egfr_lt: 30,
            warn_egfr_lt: 45,
        },
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "29046",
        generic_name: "lisinopril",
        aliases: &["prinivil", "zestril"],
        classes: &[DrugClass::AceInhibitor],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(40.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 10,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "52175",
        generic_name: "losartan",
        aliases: &["cozaar"],
        classes: &[DrugClass::Arb],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(100.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "1656340",
        generic_name: "sacubitril-valsartan",
        aliases: &["entresto", "sacubitril", "sacubitril / valsartan"],
        classes: &[DrugClass::Arni],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(400.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "69749",
        generic_name: "valsartan",
        aliases: &["diovan"],
        classes: &[DrugClass::Arb],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(320.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 0,
        },
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "9997",
        generic_name: "spironolactone",
        aliases: &["aldactone"],
        classes: &[DrugClass::PotassiumSparingDiuretic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(200.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 30,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "8591",
        generic_name: "potassium chloride",
        aliases: &["k-dur", "klor-con"],
        classes: &[DrugClass::PotassiumSupplement],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(8000.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 45,
            block_crcl_lt: 20,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "10831",
        generic_name: "sulfamethoxazole-trimethoprim",
        aliases: &[
            "bactrim",
            "septra",
            "tmp-smx",
            "sulfamethoxazole",
            "sulfonamides",
        ],
        classes: &[DrugClass::SulfonamideAntibiotic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(3200.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "36437",
        generic_name: "sertraline",
        aliases: &["zoloft"],
        classes: &[DrugClass::Ssri],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(200.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::Conditional,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "10689",
        generic_name: "tramadol",
        aliases: &["ultram"],
        classes: &[DrugClass::OpioidAnalgesic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(400.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: Some(12.0),
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: true,
        mme_conversion_factor: Some(0.1),
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "8123",
        generic_name: "phenelzine",
        aliases: &["nardil"],
        classes: &[DrugClass::MaoInhibitor],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(90.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "25480",
        generic_name: "gabapentin",
        aliases: &["neurontin"],
        classes: &[DrugClass::Gabapentinoid],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(3600.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 60,
            block_crcl_lt: 15,
        },
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "11124",
        generic_name: "vancomycin",
        aliases: &["vancocin"],
        classes: &[DrugClass::Glycopeptide],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(4000.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 60,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "1819",
        generic_name: "buprenorphine",
        aliases: &["suboxone", "subutex", "buprenorphine-naloxone"],
        classes: &[DrugClass::OpioidPartialAgonistSud],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(24.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::SubstanceUsePart2),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "7804",
        generic_name: "oxycodone",
        aliases: &["roxicodone", "percocet", "oxycontin"],
        classes: &[DrugClass::OpioidAnalgesic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(120.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: true,
        mme_conversion_factor: Some(1.5),
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "476556",
        generic_name: "emtricitabine-tenofovir",
        aliases: &["truvada", "descovy"],
        classes: &[DrugClass::AntiretroviralPrep],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(500.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 60,
            block_crcl_lt: 30,
        },
        high_interaction_risk: false,
        inferred_sensitivity: Some(SensitivityTag::HivSti),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "6918",
        generic_name: "metoprolol",
        aliases: &["toprol", "lopressor"],
        classes: &[DrugClass::BetaBlocker],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(400.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 1,
    },
    DrugEntry {
        rxnorm: "83367",
        generic_name: "atorvastatin",
        aliases: &["lipitor"],
        classes: &[DrugClass::Statin],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(80.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: true,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "1545653",
        generic_name: "empagliflozin",
        aliases: &["jardiance"],
        classes: &[DrugClass::Sglt2Inhibitor],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(25.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 20,
        },
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "2551",
        generic_name: "ciprofloxacin",
        aliases: &["cipro"],
        classes: &[DrugClass::Fluoroquinolone],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(1500.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::KnownHighRisk,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: Some(18.0),
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "82122",
        generic_name: "levofloxacin",
        aliases: &["levaquin"],
        classes: &[DrugClass::Fluoroquinolone],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(750.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 20,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::KnownHighRisk,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: Some(18.0),
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "21212",
        generic_name: "clarithromycin",
        aliases: &["biaxin"],
        classes: &[DrugClass::Macrolide],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(1000.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 10,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::KnownHighRisk,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "4413",
        generic_name: "gentamicin",
        aliases: &["garamycin"],
        classes: &[DrugClass::Aminoglycoside],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(600.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 60,
            block_crcl_lt: 20,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "3407",
        generic_name: "digoxin",
        aliases: &["lanoxin"],
        classes: &[DrugClass::CardiacGlycoside],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(0.5),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 1,
    },
    DrugEntry {
        rxnorm: "703",
        generic_name: "amiodarone",
        aliases: &["cordarone", "pacerone"],
        classes: &[DrugClass::Antiarrhythmic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(1200.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::KnownHighRisk,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: true,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "6448",
        generic_name: "lithium",
        aliases: &["lithobid", "eskalith"],
        classes: &[DrugClass::MoodStabilizerLithium],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(1800.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 60,
            block_crcl_lt: 30,
        },
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: true,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "1037042",
        generic_name: "dabigatran",
        aliases: &["pradaxa"],
        classes: &[DrugClass::Doac],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(300.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 30,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "4815",
        generic_name: "glyburide",
        aliases: &["diabeta", "micronase"],
        classes: &[DrugClass::Sulfonylurea],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(20.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 30,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: Some(
            "High risk of severe prolonged hypoglycemia in adults >= 65y (AGS Beers)",
        ),
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "4821",
        generic_name: "glipizide",
        aliases: &["glucotrol"],
        classes: &[DrugClass::Sulfonylurea],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(40.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "6470",
        generic_name: "lorazepam",
        aliases: &["ativan"],
        classes: &[DrugClass::Benzodiazepine],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(10.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: Some(
            "Benzodiazepine increases cognitive impairment, delirium, falls, and fractures in adults >= 65y (AGS Beers)",
        ),
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 1,
    },
    DrugEntry {
        rxnorm: "596",
        generic_name: "alprazolam",
        aliases: &["xanax"],
        classes: &[DrugClass::Benzodiazepine],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(10.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: Some(
            "Benzodiazepine increases cognitive impairment, delirium, falls, and fractures in adults >= 65y (AGS Beers)",
        ),
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 1,
    },
    DrugEntry {
        rxnorm: "7052",
        generic_name: "morphine",
        aliases: &["ms contin"],
        classes: &[DrugClass::OpioidAnalgesic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(200.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: Some(1.0),
        acb_score: 1,
    },
    DrugEntry {
        rxnorm: "3423",
        generic_name: "hydromorphone",
        aliases: &["dilaudid"],
        classes: &[DrugClass::OpioidAnalgesic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(64.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: Some(4.0),
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "519",
        generic_name: "allopurinol",
        aliases: &["zyloprim"],
        classes: &[DrugClass::XanthineOxidaseInhibitor],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(800.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 60,
            block_crcl_lt: 10,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "1256",
        generic_name: "azathioprine",
        aliases: &["imuran"],
        classes: &[DrugClass::Antimetabolite],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(250.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 10,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "6851",
        generic_name: "methotrexate",
        aliases: &["trexall", "mtx"],
        classes: &[DrugClass::Antimetabolite],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(30.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 60,
            block_crcl_lt: 30,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: true,
        lactation_contraindicated: true,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "4603",
        generic_name: "furosemide",
        aliases: &["lasix"],
        classes: &[DrugClass::LoopDiuretic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(600.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 1,
    },
    DrugEntry {
        rxnorm: "5487",
        generic_name: "hydrochlorothiazide",
        aliases: &["hctz", "microzide"],
        classes: &[DrugClass::ThiazideDiuretic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(50.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "17767",
        generic_name: "amlodipine",
        aliases: &["norvasc"],
        classes: &[DrugClass::CalciumChannelBlocker],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(10.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "32968",
        generic_name: "clopidogrel",
        aliases: &["plavix"],
        classes: &[DrugClass::Antiplatelet],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(300.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "7646",
        generic_name: "omeprazole",
        aliases: &["prilosec"],
        classes: &[DrugClass::ProtonPumpInhibitor],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(80.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "8787",
        generic_name: "propranolol",
        aliases: &["inderal"],
        classes: &[DrugClass::BetaBlocker, DrugClass::NonSelectiveBetaBlocker],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(640.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "20352",
        generic_name: "carvedilol",
        aliases: &["coreg", "coreg cr"],
        classes: &[DrugClass::BetaBlocker, DrugClass::NonSelectiveBetaBlocker],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(100.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: true, // labeling: contraindicated in severe hepatic impairment
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "274783",
        generic_name: "insulin glargine",
        aliases: &["lantus", "basaglar", "toujeo"],
        classes: &[DrugClass::Insulin],
        beta_lactam_r1: None,
        max_daily_dose_mg: None,
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "6813",
        generic_name: "methadone",
        aliases: &["dolophine", "methadose"],
        classes: &[DrugClass::OpioidAnalgesic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(200.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::SubstanceUsePart2),
        qtc_risk: QtcRisk::KnownHighRisk,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: Some(4.0),
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "7243",
        generic_name: "naltrexone",
        aliases: &["vivitrol", "revia"],
        classes: &[DrugClass::OpioidAntagonist],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(150.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::SubstanceUsePart2),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "51272",
        generic_name: "quetiapine",
        aliases: &["seroquel"],
        classes: &[DrugClass::AtypicalAntipsychotic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(800.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::Conditional,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 3,
    },
    DrugEntry {
        rxnorm: "161",
        generic_name: "acetaminophen",
        aliases: &["tylenol", "apcp", "paracetamol", "apap"],
        classes: &[DrugClass::Acetaminophen],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(4000.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: Some(75.0),
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "5093",
        generic_name: "haloperidol",
        aliases: &["haldol"],
        classes: &[DrugClass::TypicalAntipsychotic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(100.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::KnownHighRisk,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 1,
    },
    DrugEntry {
        rxnorm: "26225",
        generic_name: "ondansetron",
        aliases: &["zofran"],
        classes: &[DrugClass::Antiemetic5Ht3],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(24.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::KnownHighRisk,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "321988",
        generic_name: "escitalopram",
        aliases: &["lexapro"],
        classes: &[DrugClass::Ssri],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(20.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::KnownHighRisk,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "2556",
        generic_name: "citalopram",
        aliases: &["celexa"],
        classes: &[DrugClass::Ssri],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(40.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::KnownHighRisk,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "11118",
        generic_name: "valproate",
        aliases: &["depakote", "valproic acid", "divalproex"],
        classes: &[DrugClass::AnticonvulsantTeratogen],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(3000.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: true,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "6064",
        generic_name: "isotretinoin",
        aliases: &["accutane", "claravis"],
        classes: &[DrugClass::Retinoid],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(120.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: Some(12.0),
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: true,
        lactation_contraindicated: true,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "2670",
        generic_name: "codeine",
        aliases: &["codeine sulfate"],
        classes: &[DrugClass::OpioidAnalgesic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(360.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 50,
            block_crcl_lt: 15,
        },
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: Some(12.0),
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: true,
        mme_conversion_factor: Some(0.15),
        acb_score: 1,
    },
    DrugEntry {
        rxnorm: "5489",
        generic_name: "hydrocodone",
        aliases: &["zohydro", "hyslingla"],
        classes: &[DrugClass::OpioidAnalgesic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(120.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: Some(1.0),
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "10829",
        generic_name: "trimethoprim",
        aliases: &["primsol"],
        classes: &[],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(320.0),
        renal_rule: RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt: 30,
            block_crcl_lt: 15,
        },
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "48203",
        generic_name: "clavulanate",
        aliases: &["clavulanic acid"],
        classes: &[DrugClass::BetaLactamaseInhibitor],
        beta_lactam_r1: None,
        max_daily_dose_mg: None,
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "3498",
        generic_name: "diphenhydramine",
        aliases: &["benadryl"],
        classes: &[DrugClass::FirstGenAntihistamine],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(300.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: Some(
            "Strong anticholinergic; high delirium and fall risk in adults >= 65y (AGS Beers)",
        ),
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 3,
    },
    DrugEntry {
        rxnorm: "704",
        generic_name: "amitriptyline",
        aliases: &["elavil"],
        classes: &[DrugClass::TricyclicAntidepressant],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(150.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::Conditional,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: Some(
            "Strong anticholinergic and orthostatic hypotension risk in adults >= 65y (AGS Beers)",
        ),
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 3,
    },
    DrugEntry {
        rxnorm: "39993",
        generic_name: "zolpidem",
        aliases: &["ambien"],
        classes: &[DrugClass::ZDrugHypnotic],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(10.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: Some(
            "Non-benzodiazepine hypnotic increases delirium, falls, and fractures in adults >= 65y (AGS Beers)",
        ),
        hepatic_contraindicated: false,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
    DrugEntry {
        rxnorm: "3322",
        generic_name: "diazepam",
        aliases: &["valium"],
        classes: &[DrugClass::Benzodiazepine],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(40.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: Some(SensitivityTag::BehavioralHealth),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: Some(
            "Long-acting benzodiazepine increases sedation, delirium, and fall risk in adults >= 65y (AGS Beers)",
        ),
        hepatic_contraindicated: true,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 1,
    },
    DrugEntry {
        rxnorm: "2002",
        generic_name: "carbamazepine",
        aliases: &["tegretol", "carbamazepine"],
        classes: &[DrugClass::AnticonvulsantTeratogen],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(1600.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: true,
        inferred_sensitivity: None,
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: true,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: true,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 2,
    },
    DrugEntry {
        rxnorm: "190521",
        generic_name: "abacavir",
        aliases: &["ziagen", "abacavir"],
        classes: &[DrugClass::AntiretroviralPrep],
        beta_lactam_r1: None,
        max_daily_dose_mg: Some(600.0),
        renal_rule: RenalClearanceRule::None,
        high_interaction_risk: false,
        inferred_sensitivity: Some(SensitivityTag::HivSti),
        qtc_risk: QtcRisk::None,
        teratogenic_in_pregnancy: false,
        pediatric_min_age_years: None,
        pediatric_max_mg_per_kg_day: None,
        beers_geriatric_avoid: None,
        hepatic_contraindicated: true,
        lactation_contraindicated: false,
        mme_conversion_factor: None,
        acb_score: 0,
    },
];

static COMBO_TABLE: &[ComboProduct] = &[
    ComboProduct {
        rxnorm_codes: &["1049221", "214182", "1049621"],
        aliases: &[
            "percocet",
            "endocet",
            "oxycodone-acetaminophen",
            "oxycodone/acetaminophen",
            "oxycodone acetaminophen",
        ],
        ingredient_rxnorms: &["7804", "161"],
        acetaminophen_mg_per_unit: Some(325.0),
    },
    ComboProduct {
        rxnorm_codes: &["857005", "856987"],
        aliases: &[
            "norco",
            "vicodin",
            "hydrocodone-acetaminophen",
            "hydrocodone/acetaminophen",
            "hydrocodone acetaminophen",
        ],
        ingredient_rxnorms: &["5489", "161"],
        acetaminophen_mg_per_unit: Some(325.0),
    },
    ComboProduct {
        rxnorm_codes: &["197319", "617296"],
        aliases: &[
            "augmentin",
            "amoxicillin-clavulanate",
            "amoxicillin/clavulanate",
            "amoxicillin clavulanate",
        ],
        ingredient_rxnorms: &["723", "48203"],
        acetaminophen_mg_per_unit: None,
    },
    ComboProduct {
        rxnorm_codes: &["198335", "208161"],
        aliases: &[
            "bactrim",
            "septra",
            "sulfamethoxazole-trimethoprim",
            "tmp-smx",
        ],
        ingredient_rxnorms: &["10831", "10829"],
        acetaminophen_mg_per_unit: None,
    },
    ComboProduct {
        rxnorm_codes: &["1010600", "352362"],
        aliases: &[
            "suboxone",
            "buprenorphine-naloxone",
            "buprenorphine / naloxone",
            "buprenorphine/naloxone",
        ],
        ingredient_rxnorms: &["1819"],
        acetaminophen_mg_per_unit: None,
    },
    ComboProduct {
        rxnorm_codes: &["312440", "1659131"],
        aliases: &[
            "zosyn",
            "piperacillin-tazobactam",
            "piperacillin tazobactam",
        ],
        ingredient_rxnorms: &["8339"],
        acetaminophen_mg_per_unit: None,
    },
    ComboProduct {
        rxnorm_codes: &["197884"],
        aliases: &[
            "zestoretic",
            "prinzide",
            "lisinopril-hydrochlorothiazide",
            "lisinopril-hctz",
        ],
        ingredient_rxnorms: &["29046", "5487"],
        acetaminophen_mg_per_unit: None,
    },
];

static LOINC_TABLE: &[LoincAnalyte] = &[
    LoincAnalyte {
        loinc: "2160-0",
        display: "Serum Creatinine",
        kind: AnalyteKind::Creatinine,
        canonical_unit: "mg/dL",
        molar_mass_g_per_mol: Some(113.12),
        ref_low: Some(0.6),
        ref_high: Some(1.2),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "98979-8",
        display: "eGFR (CKD-EPI 2021)",
        kind: AnalyteKind::Egfr,
        canonical_unit: "mL/min/1.73m2",
        molar_mass_g_per_mol: None,
        ref_low: Some(60.0),
        ref_high: None,
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "33914-3",
        display: "eGFR",
        kind: AnalyteKind::Egfr,
        canonical_unit: "mL/min/1.73m2",
        molar_mass_g_per_mol: None,
        ref_low: Some(60.0),
        ref_high: None,
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "4548-4",
        display: "Hemoglobin A1c",
        kind: AnalyteKind::Hba1c,
        canonical_unit: "%",
        molar_mass_g_per_mol: None,
        ref_low: Some(4.0),
        ref_high: Some(5.6),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "2823-3",
        display: "Serum Potassium",
        kind: AnalyteKind::Potassium,
        canonical_unit: "mmol/L",
        molar_mass_g_per_mol: Some(39.10),
        ref_low: Some(3.5),
        ref_high: Some(5.1),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "6301-6",
        display: "INR",
        kind: AnalyteKind::Inr,
        canonical_unit: "{INR}",
        molar_mass_g_per_mol: None,
        ref_low: Some(2.0),
        ref_high: Some(3.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "2345-7",
        display: "Serum Glucose",
        kind: AnalyteKind::Glucose,
        canonical_unit: "mg/dL",
        molar_mass_g_per_mol: Some(180.16),
        ref_low: Some(70.0),
        ref_high: Some(99.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "29463-7",
        display: "Body Weight",
        kind: AnalyteKind::Weight,
        canonical_unit: "kg",
        molar_mass_g_per_mol: None,
        ref_low: None,
        ref_high: None,
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "8480-6",
        display: "Systolic BP",
        kind: AnalyteKind::SystolicBp,
        canonical_unit: "mmHg",
        molar_mass_g_per_mol: None,
        ref_low: Some(90.0),
        ref_high: Some(129.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "8462-4",
        display: "Diastolic BP",
        kind: AnalyteKind::DiastolicBp,
        canonical_unit: "mmHg",
        molar_mass_g_per_mol: None,
        ref_low: Some(60.0),
        ref_high: Some(80.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "20447-9",
        display: "HIV-1 RNA Viral Load",
        kind: AnalyteKind::HivViralLoad,
        canonical_unit: "copies/mL",
        molar_mass_g_per_mol: None,
        ref_low: None,
        ref_high: None,
        inferred_sensitivity: Some(SensitivityTag::HivSti),
    },
    LoincAnalyte {
        loinc: "21198-7",
        display: "Beta-hCG",
        kind: AnalyteKind::BetaHcg,
        canonical_unit: "mIU/mL",
        molar_mass_g_per_mol: None,
        ref_low: None,
        ref_high: None,
        inferred_sensitivity: Some(SensitivityTag::ReproductiveHealth),
    },
    LoincAnalyte {
        loinc: "2106-3",
        display: "Pregnancy test urine",
        kind: AnalyteKind::BetaHcg,
        canonical_unit: "qualitative",
        molar_mass_g_per_mol: None,
        ref_low: None,
        ref_high: None,
        inferred_sensitivity: Some(SensitivityTag::ReproductiveHealth),
    },
    LoincAnalyte {
        loinc: "1742-6",
        display: "Alanine aminotransferase (ALT)",
        kind: AnalyteKind::Alt,
        canonical_unit: "U/L",
        molar_mass_g_per_mol: None,
        ref_low: Some(7.0),
        ref_high: Some(40.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "1920-8",
        display: "Aspartate aminotransferase (AST)",
        kind: AnalyteKind::Ast,
        canonical_unit: "U/L",
        molar_mass_g_per_mol: None,
        ref_low: Some(8.0),
        ref_high: Some(40.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "1975-2",
        display: "Total Bilirubin",
        kind: AnalyteKind::Bilirubin,
        canonical_unit: "mg/dL",
        molar_mass_g_per_mol: Some(584.66),
        ref_low: Some(0.1),
        ref_high: Some(1.2),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "2951-2",
        display: "Serum Sodium",
        kind: AnalyteKind::Sodium,
        canonical_unit: "mmol/L",
        molar_mass_g_per_mol: Some(22.99),
        ref_low: Some(135.0),
        ref_high: Some(145.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "777-3",
        display: "Platelet Count",
        kind: AnalyteKind::Platelets,
        canonical_unit: "10*3/uL",
        molar_mass_g_per_mol: None,
        ref_low: Some(150.0),
        ref_high: Some(450.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "8867-4",
        display: "Heart Rate",
        kind: AnalyteKind::HeartRate,
        canonical_unit: "/min",
        molar_mass_g_per_mol: None,
        ref_low: Some(60.0),
        ref_high: Some(100.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "2708-6",
        display: "Oxygen Saturation (SpO2)",
        kind: AnalyteKind::Spo2,
        canonical_unit: "%",
        molar_mass_g_per_mol: None,
        ref_low: Some(95.0),
        ref_high: Some(100.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "59408-5",
        display: "Oxygen Saturation by Pulse Oximetry",
        kind: AnalyteKind::Spo2,
        canonical_unit: "%",
        molar_mass_g_per_mol: None,
        ref_low: Some(95.0),
        ref_high: Some(100.0),
        inferred_sensitivity: None,
    },
    LoincAnalyte {
        loinc: "8310-5",
        display: "Body Temperature",
        kind: AnalyteKind::Temperature,
        canonical_unit: "Cel",
        molar_mass_g_per_mol: None,
        ref_low: Some(36.1),
        ref_high: Some(37.8),
        inferred_sensitivity: None,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_creatinine_umol_to_mg_dl() {
        let lex = ClinicalLexicon::default();
        let scr = lex.lookup_analyte(Some("2160-0"), "").unwrap();
        let (val, unit) = lex.normalize_quantity(scr, 169.7, "umol/L").unwrap();
        assert_eq!(unit, "mg/dL");
        assert!((val - 1.92).abs() <= 0.02);
    }

    #[test]
    fn differentiates_egfr_and_cockcroft_gault_crcl() {
        let egfr = calc_egfr_ckd_epi_2021(1.92, 68.0, BiologicalSex::Female).unwrap();
        let crcl = calc_crcl_cockcroft_gault(1.92, 68.0, 52.0, BiologicalSex::Female).unwrap();
        assert!((egfr - 28.0).abs() < 3.0);
        assert!((crcl - 23.0).abs() < 3.0);
        assert_ne!(egfr, crcl);
    }

    #[test]
    fn includes_pgx_drugs_and_acb_scores() {
        let lex = ClinicalLexicon::default();
        let cbz = lex.lookup_drug(Some("2002"), "").unwrap();
        assert_eq!(cbz.generic_name, "carbamazepine");
        assert!(cbz.teratogenic_in_pregnancy);

        let abc = lex.lookup_drug(Some("190521"), "").unwrap();
        assert_eq!(abc.generic_name, "abacavir");
        assert_eq!(abc.inferred_sensitivity, Some(SensitivityTag::HivSti));

        let dph = lex.lookup_drug(None, "Diphenhydramine").unwrap();
        let ami = lex.lookup_drug(None, "Amitriptyline").unwrap();
        assert_eq!(dph.acb_score, 3);
        assert_eq!(ami.acb_score, 3);
    }

    #[test]
    fn includes_sodium_and_platelets_loinc_entries() {
        let lex = ClinicalLexicon::default();

        let na = lex.lookup_analyte(Some("2951-2"), "").unwrap();
        assert_eq!(na.kind, AnalyteKind::Sodium);
        assert_eq!(na.display, "Serum Sodium");
        assert_eq!(na.canonical_unit, "mmol/L");
        assert_eq!(na.ref_low, Some(135.0));
        assert_eq!(na.ref_high, Some(145.0));
        let (na_val, na_unit) = lex.normalize_quantity(na, 128.0, "mEq/L").unwrap();
        assert_eq!(na_val, 128.0);
        assert_eq!(na_unit, "mmol/L");

        let plt = lex.lookup_analyte(Some("777-3"), "").unwrap();
        assert_eq!(plt.kind, AnalyteKind::Platelets);
        assert_eq!(plt.display, "Platelet Count");
        assert_eq!(plt.canonical_unit, "10*3/uL");
        assert_eq!(plt.ref_low, Some(150.0));
        assert_eq!(plt.ref_high, Some(450.0));
        let (plt_val, plt_unit) = lex.normalize_quantity(plt, 42.0, "10*3/uL").unwrap();
        assert_eq!(plt_val, 42.0);
        assert_eq!(plt_unit, "10*3/uL");
        let (plt_ku, plt_ku_unit) = lex.normalize_quantity(plt, 42.0, "K/uL").unwrap();
        assert_eq!(plt_ku, 42.0);
        assert_eq!(plt_ku_unit, "10*3/uL");
    }

    #[test]
    fn verified_overlay_json_enforces_sha256_fail_closed() {
        let lex = ClinicalLexicon::default();
        let pack_json = r#"{
            "pack_id": "custom-test-pack",
            "version": "0.6.0",
            "drugs": [
                {
                    "rxnorm": "999999",
                    "generic_name": "testizumab",
                    "aliases": ["testimab"],
                    "classes": []
                }
            ]
        }"#;
        let digest = sha256_hex(pack_json.as_bytes());
        let upper_padded = format!("  {}  ", digest.to_ascii_uppercase());

        let loaded = lex
            .with_verified_overlay_json(pack_json, &upper_padded)
            .expect("exact SHA-256 should load overlay");
        assert_eq!(loaded.overlay_pack_id, "custom-test-pack");
        assert!(loaded.lookup_overlay_drug(Some("999999"), "").is_some());

        let mut tampered = pack_json.to_string();
        tampered = tampered.replacen("testizumab", "testizumac", 1);
        let err = lex
            .with_verified_overlay_json(&tampered, &digest)
            .expect_err("1-char tamper must fail closed");
        assert!(err.contains("SHA-256 mismatch"));

        assert!(lex.with_verified_overlay_json(pack_json, "").is_err());
    }

    #[test]
    fn normalizes_vitals_units() {
        let lex = ClinicalLexicon::default();

        let hr = lex.lookup_analyte(Some("8867-4"), "").unwrap();
        assert_eq!(hr.kind, AnalyteKind::HeartRate);
        assert_eq!(
            lex.normalize_quantity(hr, 72.0, "bpm"),
            Some((72.0, "/min".to_string()))
        );

        let temp = lex.lookup_analyte(Some("8310-5"), "").unwrap();
        assert_eq!(temp.kind, AnalyteKind::Temperature);
        assert_eq!(
            lex.normalize_quantity(temp, 98.6, "[degF]"),
            Some((37.0, "Cel".to_string()))
        );
        assert_eq!(
            lex.normalize_quantity(temp, 101.3, "F"),
            Some((38.5, "Cel".to_string()))
        );

        let spo2 = lex.lookup_analyte(Some("2708-6"), "").unwrap();
        assert_eq!(spo2.kind, AnalyteKind::Spo2);
        assert_eq!(
            lex.normalize_quantity(spo2, 98.0, "%"),
            Some((98.0, "%".to_string()))
        );
        assert_eq!(
            lex.normalize_quantity(spo2, 97.0, "%{O2}"),
            Some((97.0, "%".to_string()))
        );

        let spo2_pulse = lex.lookup_analyte(Some("59408-5"), "").unwrap();
        assert_eq!(spo2_pulse.kind, AnalyteKind::Spo2);

        let carv = lex.lookup_drug(Some("20352"), "").unwrap();
        assert_eq!(carv.generic_name, "carvedilol");
        assert!(carv.hepatic_contraindicated);
    }
}
