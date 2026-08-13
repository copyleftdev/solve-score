//! Calibration against the reference calculator, and the algebra `maxplus` is specified to obey.

// Reproducing the published figures exactly is the point of this suite, so bit-equality
// against them is deliberate rather than a tolerance bug.
#![allow(clippy::float_cmp)]

use hegel::generators::{self, Generator};
use solve::{
    Assessment, CodeAnalysis, CodeLength, ExpertKnowledge, ExploitDevelopment, Score,
    VulnerabilityDiscovery, maxplus,
};

const EPS: f64 = 1e-9;

/// One row of the SOLVE v0.5 reference calculator's `DownUnderCTF` 2023 examples sheet.
struct Case {
    name: &'static str,
    readability: f64,
    analysis_complexity: f64,
    length: u64,
    attack_surface: f64,
    cwes: usize,
    vuln_complexity: f64,
    locality: f64,
    exploit_complexity: f64,
    techniques: usize,
    harness: f64,
    expert: f64,
    components: [f64; 4],
    score: f64,
}

impl Case {
    fn assessment(&self) -> Assessment {
        Assessment {
            code_analysis: CodeAnalysis {
                readability: Score::lit(self.readability),
                complexity: Score::lit(self.analysis_complexity),
                length: CodeLength::Units(self.length),
                attack_surface: Score::lit(self.attack_surface),
            },
            vulnerability_discovery: VulnerabilityDiscovery::with_cwe_count(
                self.cwes,
                Score::lit(self.vuln_complexity),
                Score::lit(self.locality),
            ),
            exploit_development: ExploitDevelopment::with_technique_count(
                Score::lit(self.exploit_complexity),
                self.techniques,
                Score::lit(self.harness),
            ),
            expert_knowledge: if self.expert == 0.0 {
                ExpertKnowledge::none()
            } else {
                ExpertKnowledge::new([solve::DomainRequirement::new(
                    solve::Domain::Other("unspecified".into()),
                    Score::lit(self.expert),
                )])
            },
        }
    }
}

/// Published assessments of sixteen `DownUnderCTF` 2023 challenges, with the component totals and
/// combined scores the reference calculator produced for them.
const CASES: &[Case] = &[
    Case {
        name: "xxd-server",
        readability: 0.0,
        analysis_complexity: 2.0,
        length: 862,
        attack_surface: 0.0,
        cwes: 1,
        vuln_complexity: 1.0,
        locality: 2.0,
        exploit_complexity: 1.0,
        techniques: 0,
        harness: 2.0,
        expert: 0.0,
        components: [1.3, 2.0, 2.0, 0.0],
        score: 2.318_181_818_181_818_2,
    },
    Case {
        name: "one byte",
        readability: 5.0,
        analysis_complexity: 0.0,
        length: 379,
        attack_surface: 0.0,
        cwes: 1,
        vuln_complexity: 0.0,
        locality: 0.0,
        exploit_complexity: 2.0,
        techniques: 0,
        harness: 0.0,
        expert: 0.0,
        components: [0.0, 0.8, 2.0, 0.0],
        score: 1.939_393_939_393_939_4,
    },
    Case {
        name: "complementary",
        readability: 0.0,
        analysis_complexity: 0.0,
        length: 81,
        attack_surface: 0.0,
        cwes: 1,
        vuln_complexity: 0.0,
        locality: 0.0,
        exploit_complexity: 1.0,
        techniques: 0,
        harness: 0.0,
        expert: 0.0,
        components: [0.0, 0.8, 1.0, 0.0],
        score: 1.151_515_151_515_151_6,
    },
    Case {
        name: "pyny",
        readability: 4.0,
        analysis_complexity: 1.0,
        length: 93,
        attack_surface: 0.0,
        cwes: 0,
        vuln_complexity: 0.0,
        locality: 0.0,
        exploit_complexity: 0.0,
        techniques: 0,
        harness: 0.0,
        expert: 0.0,
        components: [0.7, 0.0, 0.0, 0.0],
        score: 0.636_363_636_363_636_4,
    },
    Case {
        name: "apbq rsa i",
        readability: 0.0,
        analysis_complexity: 0.0,
        length: 833,
        attack_surface: 0.0,
        cwes: 1,
        vuln_complexity: 2.0,
        locality: 0.0,
        exploit_complexity: 2.0,
        techniques: 0,
        harness: 0.0,
        expert: 2.0,
        components: [0.0, 2.4, 2.0, 2.0],
        score: 2.686_868_686_868_687,
    },
    Case {
        name: "safe calculator",
        readability: 8.0,
        analysis_complexity: 3.0,
        length: 294,
        attack_surface: 0.0,
        cwes: 1,
        vuln_complexity: 2.0,
        locality: 3.0,
        exploit_complexity: 2.0,
        techniques: 0,
        harness: 1.0,
        expert: 0.0,
        components: [2.0, 3.0, 2.0, 0.0],
        score: 3.131_313_131_313_131_3,
    },
    Case {
        name: "masked squares flag checker",
        readability: 7.0,
        analysis_complexity: 3.0,
        length: 305,
        attack_surface: 0.0,
        cwes: 0,
        vuln_complexity: 0.0,
        locality: 0.0,
        exploit_complexity: 4.0,
        techniques: 0,
        harness: 0.0,
        expert: 0.0,
        components: [2.0, 0.0, 4.0, 0.0],
        score: 3.787_878_787_878_788,
    },
    Case {
        name: "cgi fridays",
        readability: 0.0,
        analysis_complexity: 1.0,
        length: 952,
        attack_surface: 0.0,
        cwes: 3,
        vuln_complexity: 1.0,
        locality: 3.0,
        exploit_complexity: 2.0,
        techniques: 0,
        harness: 0.0,
        expert: 0.0,
        components: [0.7, 3.8, 2.0, 0.0],
        score: 3.669_856_459_330_143_5,
    },
    Case {
        name: "shifty mem",
        readability: 5.0,
        analysis_complexity: 1.0,
        length: 523,
        attack_surface: 4.0,
        cwes: 2,
        vuln_complexity: 2.0,
        locality: 3.0,
        exploit_complexity: 3.0,
        techniques: 1,
        harness: 4.0,
        expert: 1.0,
        components: [1.0, 3.8, 4.0, 1.0],
        score: 4.075_757_575_757_576,
    },
    Case {
        name: "smooth jazz",
        readability: 0.0,
        analysis_complexity: 2.0,
        length: 1094,
        attack_surface: 0.0,
        cwes: 3,
        vuln_complexity: 4.0,
        locality: 5.0,
        exploit_complexity: 4.0,
        techniques: 0,
        harness: 0.0,
        expert: 4.0,
        components: [1.3, 6.6, 4.0, 4.0],
        score: 6.426_997_245_179_063,
    },
    Case {
        name: "sideways",
        readability: 7.0,
        analysis_complexity: 5.0,
        length: 59_193,
        attack_surface: 0.0,
        cwes: 0,
        vuln_complexity: 0.0,
        locality: 0.0,
        exploit_complexity: 2.0,
        techniques: 0,
        harness: 0.0,
        expert: 0.0,
        components: [4.1, 0.0, 2.0, 0.0],
        score: 3.875_092_386_881_437_5,
    },
    Case {
        name: "hhhhh",
        readability: 4.0,
        analysis_complexity: 1.0,
        length: 199,
        attack_surface: 0.0,
        cwes: 1,
        vuln_complexity: 4.0,
        locality: 0.0,
        exploit_complexity: 4.0,
        techniques: 0,
        harness: 1.0,
        expert: 2.0,
        components: [0.7, 4.0, 4.0, 2.0],
        score: 4.143_939_393_939_394,
    },
    Case {
        name: "advanced vector expositions",
        readability: 10.0,
        analysis_complexity: 8.0,
        length: 1166,
        attack_surface: 0.0,
        cwes: 0,
        vuln_complexity: 0.0,
        locality: 0.0,
        exploit_complexity: 4.0,
        techniques: 0,
        harness: 0.0,
        expert: 0.0,
        components: [5.5, 0.0, 4.0, 0.0],
        score: 5.220_385_674_931_129,
    },
    Case {
        name: "0day blog",
        readability: 0.0,
        analysis_complexity: 5.0,
        length: 800_000,
        attack_surface: 8.0,
        cwes: 2,
        vuln_complexity: 4.0,
        locality: 8.0,
        exploit_complexity: 2.0,
        techniques: 0,
        harness: 5.0,
        expert: 0.0,
        components: [3.3, 6.4, 5.0, 0.0],
        score: 6.211_174_242_424_242,
    },
    Case {
        name: "vroom vroom",
        readability: 0.0,
        analysis_complexity: 6.0,
        length: 630_000,
        attack_surface: 2.0,
        cwes: 2,
        vuln_complexity: 7.0,
        locality: 5.0,
        exploit_complexity: 8.0,
        techniques: 1,
        harness: 1.0,
        expert: 0.0,
        components: [4.0, 8.2, 9.0, 0.0],
        score: 8.592_592_592_592_592,
    },
    Case {
        name: "dilithium±",
        readability: 0.0,
        analysis_complexity: 3.0,
        length: 53_068,
        attack_surface: 2.0,
        cwes: 1,
        vuln_complexity: 9.0,
        locality: 1.0,
        exploit_complexity: 9.0,
        techniques: 0,
        harness: 0.0,
        expert: 9.0,
        components: [2.0, 8.2, 9.0, 9.0],
        score: 8.828_282_828_282_829,
    },
];

#[test]
fn reproduces_reference_calculator() {
    for case in CASES {
        let assessment = case.assessment();
        let got = assessment.components().as_array().map(Score::get);
        assert_eq!(got, case.components, "components for {}", case.name);

        let score = assessment.score().get();
        assert!(
            (score - case.score).abs() < EPS,
            "{}: got {score}, reference {}",
            case.name,
            case.score
        );
    }
}

#[test]
fn code_length_scores_match_reference() {
    for (units, expected) in [
        (0_u64, 0.0),
        (81, 0.0),
        (379, 0.0),
        (500, 0.0),
        (523, 0.1),
        (833, 0.7),
        (862, 0.8),
        (952, 0.9),
        (1094, 1.1),
        (1166, 1.2),
        (53_068, 6.7),
        (59_193, 6.9),
        (630_000, 10.0),
        (800_000, 10.0),
    ] {
        assert_eq!(
            CodeLength::Units(units).score().get(),
            expected,
            "length score for {units} units"
        );
    }
}

#[test]
fn exploit_development_has_no_lower_bound() {
    let pyny = CASES.iter().find(|c| c.name == "pyny").unwrap();
    assert_eq!(pyny.assessment().exploit_development.total(), Score::ZERO);
}

/// The specification claims the combined score is monotonic in every component. It is not.
#[test]
fn combined_score_is_not_monotonic_below_one() {
    let flat = maxplus(&[0.5, 0.5, 0.5, 0.5]) * 10.0 / 11.0;
    let raised = maxplus(&[0.6, 0.5, 0.5, 0.5]) * 10.0 / 11.0;
    assert!(
        raised < flat,
        "expected raising a component to lower the score: {raised} !< {flat}"
    );
    assert!((flat - 1.363_636_363_636_363_6).abs() < EPS);
    assert!((raised - 1.303_030_303_030_303).abs() < EPS);
}

#[hegel::test]
fn maxplus_of_a_lone_component_is_that_component(tc: hegel::TestCase) {
    let m = tc.draw(component());
    assert!((maxplus(&[m, 0.0, 0.0, 0.0]) - m).abs() < EPS);
}

#[hegel::test]
fn maxplus_of_equal_components_adds_exactly_one(tc: hegel::TestCase) {
    let m = tc.draw(component_from(f64::MIN_POSITIVE));
    assert!((maxplus(&[m, m, m, m]) - (m + 1.0)).abs() < 1e-6 * m.max(1.0));
}

#[hegel::test]
fn maxplus_lies_between_the_max_and_one_above_it(tc: hegel::TestCase) {
    let values = tc.draw(components());
    let max = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let got = maxplus(&values);
    assert!(got >= max - EPS, "{got} < {max}");
    assert!(got <= max + 1.0 + EPS, "{got} > {max} + 1");
}

#[hegel::test]
fn maxplus_rises_when_a_below_max_component_rises(tc: hegel::TestCase) {
    let mut values = tc.draw(components());
    let max = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    tc.assume(max > 0.0);
    let index = tc.draw(generators::integers::<usize>().min_value(0).max_value(3));
    tc.assume(values[index] < max);

    let before = maxplus(&values);
    values[index] = tc.draw(
        generators::floats::<f64>()
            .min_value(values[index])
            .max_value(max),
    );
    assert!(maxplus(&values) >= before - EPS);
}

/// Monotonicity holds once the largest component reaches 1.0, which covers every published
/// assessment. See `combined_score_is_not_monotonic_below_one` for what happens underneath.
#[hegel::test]
fn maxplus_is_monotonic_when_every_component_is_at_least_one(tc: hegel::TestCase) {
    let mut values: Vec<f64> = (0..4).map(|_| tc.draw(component_from(1.0))).collect();
    let index = tc.draw(generators::integers::<usize>().min_value(0).max_value(3));

    let before = maxplus(&values);
    values[index] = tc.draw(component_from(values[index]));
    assert!(
        maxplus(&values) >= before - EPS,
        "raising index {index} lowered the score"
    );
}

#[hegel::test]
fn combined_score_stays_in_range(tc: hegel::TestCase) {
    let assessment = tc.draw(assessments());
    let score = assessment.score().get();
    assert!((0.0..=10.0).contains(&score), "score {score} out of range");
    for total in assessment.components().as_array() {
        assert!((0.0..=10.0).contains(&total.get()));
    }
}

#[hegel::test]
fn only_a_straight_ten_assessment_scores_ten(tc: hegel::TestCase) {
    let assessment = tc.draw(assessments());
    let components = assessment.components().as_array();
    let all_max = components.iter().all(|&c| c == Score::MAX);
    assert_eq!(assessment.score() == Score::MAX, all_max);
}

#[hegel::test]
fn only_a_straight_zero_assessment_scores_zero(tc: hegel::TestCase) {
    let assessment = tc.draw(assessments());
    let components = assessment.components().as_array();
    let all_zero = components.iter().all(|&c| c == Score::ZERO);
    assert_eq!(assessment.score() == Score::ZERO, all_zero);
}

#[hegel::test]
fn code_length_score_never_decreases_with_more_code(tc: hegel::TestCase) {
    let smaller = tc.draw(generators::integers::<u64>());
    let larger = tc.draw(generators::integers::<u64>().min_value(smaller));
    assert!(CodeLength::Units(larger).score() >= CodeLength::Units(smaller).score());
}

#[hegel::test]
fn assembly_length_is_the_sum_of_its_parts(tc: hegel::TestCase) {
    let instructions = tc.draw(generators::integers::<u32>());
    let rodata = tc.draw(generators::integers::<u32>());
    let split = CodeLength::Assembly {
        instructions: u64::from(instructions),
        rodata_lines: u64::from(rodata),
    };
    let summed = CodeLength::Units(u64::from(instructions) + u64::from(rodata));
    assert_eq!(split.score(), summed.score());
}

#[hegel::test]
fn score_rejects_everything_outside_the_range(tc: hegel::TestCase) {
    let value = tc.draw(generators::floats::<f64>());
    match Score::new(value) {
        Ok(score) => {
            assert!((0.0..=10.0).contains(&value));
            assert_eq!(score.get(), value);
        }
        Err(_) => assert!(!value.is_finite() || !(0.0..=10.0).contains(&value)),
    }
}

#[hegel::test]
fn level_bands_partition_the_range(tc: hegel::TestCase) {
    use solve::Level;
    let score = tc.draw(component());
    let level = Score::lit(score).level();
    let expected = match score {
        v if v < 4.0 => Level::Easy,
        v if v < 7.0 => Level::Medium,
        v if v < 9.0 => Level::Hard,
        _ => Level::Expert,
    };
    assert_eq!(level, expected);
    assert!(Score::lit(score) >= Score::ZERO && Score::lit(score) <= Score::MAX);
}

fn component() -> impl Generator<f64> {
    component_from(0.0)
}

fn component_from(min: f64) -> impl Generator<f64> {
    generators::floats::<f64>().min_value(min).max_value(10.0)
}

#[hegel::composite]
fn components(tc: hegel::TestCase) -> Vec<f64> {
    (0..4).map(|_| tc.draw(component())).collect()
}

#[hegel::composite]
fn assessments(tc: hegel::TestCase) -> Assessment {
    Assessment {
        code_analysis: CodeAnalysis {
            readability: Score::lit(tc.draw(component())),
            complexity: Score::lit(tc.draw(component())),
            length: CodeLength::Units(tc.draw(generators::integers::<u64>())),
            attack_surface: Score::lit(tc.draw(component())),
        },
        vulnerability_discovery: VulnerabilityDiscovery::with_cwe_count(
            tc.draw(generators::integers::<usize>().min_value(0).max_value(12)),
            Score::lit(tc.draw(component())),
            Score::lit(tc.draw(component())),
        ),
        exploit_development: ExploitDevelopment::with_technique_count(
            Score::lit(tc.draw(component())),
            tc.draw(generators::integers::<usize>().min_value(0).max_value(12)),
            Score::lit(tc.draw(component())),
        ),
        expert_knowledge: ExpertKnowledge::new(
            (0..tc.draw(generators::integers::<usize>().min_value(0).max_value(3)))
                .map(|_| {
                    solve::DomainRequirement::new(
                        solve::Domain::LowLevel,
                        Score::lit(tc.draw(component())),
                    )
                })
                .collect::<Vec<_>>(),
        ),
    }
}
