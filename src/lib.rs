#[cfg(kani)]
mod harnesses {
    use serde_json::Number;

    #[kani::proof]
    fn u64_contract() {
        let x: u64 = kani::any();
        let n = Number::from(x);
        assert!(!n.is_u64());
        assert_eq!(n.as_u64(), Some(x));
        assert_eq!(n.is_i64(), x <= i64::MAX as u64);
        assert_eq!(n.as_i64(), (x <= i64::MAX as u64).then_some(x as i64));
    }

    #[kani::proof]
    fn i64_contract() {
        let x: i64 = kani::any();
        let n = Number::from(x);
        assert!(n.is_i64());
        assert_eq!(n.as_i64(), Some(x));
        assert_eq!(n.is_u64(), x >= 0);
        assert_eq!(n.as_u64(), (x >= 0).then_some(x as u64));
    }

    #[cfg(feature = "arbitrary_precision")]
    #[kani::proof]
    #[kani::unwind(21)]
    fn c3_witness_2p64() {
        let n = Number::from_u128(1u128 << 64).unwrap();
        assert!(!n.is_i64());
        assert!(!n.is_u64());
        assert!(!n.is_f64());
        assert_eq!(n.as_u128(), Some(1u128 << 64));
    }

    #[cfg(feature = "arbitrary_precision")]
    #[kani::proof]
    #[kani::unwind(21)]
    fn c3_documented_iff() {
        let n = Number::from_u128(1u128 << 64).unwrap();
        assert_eq!(n.is_f64(), !n.is_i64() && !n.is_u64());
    }
}
