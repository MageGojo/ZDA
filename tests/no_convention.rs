// Modified by APIzero for ZDA. See NOTICE.
//! Code of a processor whose calling convention this program does not know.
//! What it uses its registers for is not known, and the text says so. The code
//! and how it is built is in tests/fixtures/no_convention.

#[path = "common/both_answers.rs"]
mod both_answers;

/// `add3` writes a scalar result to the low half of the EE's 128-bit v0.
/// Its three live inputs are observable even without choosing an ABI.
#[test]
fn a_function_with_parameters_and_a_result_is_not_an_empty_one() {
    let found = both_answers::answers("no_convention/r5900.elf", &["add3", "nothing"]);
    let [(add3, reasons), (nothing, none)] = &found[..] else {
        panic!("{found:?}");
    };
    assert_eq!(add3["status"], "partial", "{add3}");
    assert_eq!(add3["decompilation"]["confidence"]["min"], "low");
    assert_eq!(
        add3["decompilation"]["confidence"]["register_convention_unknown"],
        true
    );
    let body = add3["pseudocode"].as_str().unwrap();
    assert!(body.contains("Calling convention unknown"), "{body}");
    assert!(
        ["r5900_r4", "r5900_r5", "r5900_r6", "return "]
            .iter()
            .all(|name| body.contains(name))
            && body.contains('+')
            && body.contains('-')
            && (body.contains("<< 2") || body.contains("* 4"))
            && !body.contains("__opaque")
            && !body.contains("r5900_r31"),
        "{body}"
    );
    let expected = "the calling convention is unknown. Register inputs and possible results describe observed data flow only";
    assert!(
        reasons.iter().any(|reason| reason == expected),
        "{reasons:?}"
    );

    assert_eq!(nothing["status"], "complete", "{none:?} {nothing}");
    assert!(
        nothing["decompilation"]["confidence"]
            .get("register_convention_unknown")
            .is_none()
    );
    assert_eq!(nothing["pseudocode"], "void nothing() {\n}\n", "{nothing}");
}
