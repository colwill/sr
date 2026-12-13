//! Statistics for sampling audits: Beta CDF and acceptance-sample sizing.
//!
//! Model: a flow's per-hunk defect rate `p` has a Beta(a, b) prior built from its audit
//! history. If `n` sampled hunks all pass, the posterior is Beta(a, b + n). We want the
//! smallest `n` with P(p < tolerable | data) ≥ confidence.

fn ln_gamma(x: f64) -> f64 {
    const COF: [f64; 6] = [
        76.180_091_729_471_46,
        -86.505_320_329_416_77,
        24.014_098_240_830_91,
        -1.231_739_572_450_155,
        0.001_208_650_973_866_179,
        -0.000_005_395_239_384_953,
    ];
    let mut y = x;
    let tmp = x + 5.5;
    let tmp = tmp - (x + 0.5) * tmp.ln();
    let mut ser = 1.000_000_000_190_015;
    for c in COF {
        y += 1.0;
        ser += c / y;
    }
    -tmp + (2.506_628_274_631_000_5 * ser / x).ln()
}

fn beta_cf(a: f64, b: f64, x: f64) -> f64 {
    const MAX_ITER: usize = 500;
    const EPS: f64 = 3e-14;
    const FPMIN: f64 = 1e-300;
    let (qab, qap, qam) = (a + b, a + 1.0, a - 1.0);
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..=MAX_ITER {
        let m = m as f64;
        let m2 = 2.0 * m;
        let aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;
        let aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < EPS {
            break;
        }
    }
    h
}

pub fn beta_cdf(x: f64, a: f64, b: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let bt = (ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln()).exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        bt * beta_cf(a, b, x) / a
    } else {
        1.0 - bt * beta_cf(b, a, 1.0 - x) / b
    }
}

pub fn sample_size(
    population: usize,
    a: f64,
    b: f64,
    tolerable: f64,
    confidence: f64,
    min: usize,
) -> usize {
    let min = min.min(population);
    for n in min..=population {
        if beta_cdf(tolerable, a, b + n as f64) >= confidence - 1e-9 {
            return n;
        }
    }
    population
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beta_cdf_matches_closed_forms() {
        for b in [1.0, 2.0, 10.0, 58.5] {
            let x: f64 = 0.05;
            assert!((beta_cdf(x, 1.0, b) - (1.0 - (1.0 - x).powf(b))).abs() < 1e-9);
        }
        assert!((beta_cdf(0.3, 2.0, 1.0) - 0.09).abs() < 1e-9);
        assert!((beta_cdf(0.2, 3.5, 7.0) - (1.0 - beta_cdf(0.8, 7.0, 3.5))).abs() < 1e-9);
    }

    #[test]
    fn new_flow_needs_classic_zero_acceptance_sample() {
        assert_eq!(sample_size(1000, 1.0, 1.0, 0.05, 0.95, 1), 58);
        assert_eq!(sample_size(12, 1.0, 1.0, 0.05, 0.95, 1), 12);
    }

    #[test]
    fn trust_reduces_sample_and_defects_increase_it() {
        let fresh = sample_size(1000, 1.0, 1.0, 0.05, 0.95, 1);
        let trusted = sample_size(1000, 1.0, 1.0 + 0.5 * 80.0, 0.05, 0.95, 1);
        let burned = sample_size(1000, 1.0 + 0.5 * 4.0, 1.0 + 0.5 * 76.0, 0.05, 0.95, 1);
        assert!(trusted < fresh, "{trusted} < {fresh}");
        assert!(burned > trusted, "{burned} > {trusted}");
        assert_eq!(
            sample_size(1000, 1.0, 1000.0, 0.05, 0.95, 3),
            3,
            "never below the minimum"
        );
    }
}
