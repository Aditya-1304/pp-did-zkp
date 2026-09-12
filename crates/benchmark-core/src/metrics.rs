use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct DistributionSummary {
    pub count: usize,

    pub median: f64,

    pub p95: f64,

    pub minimum: f64,

    pub maximum: f64,

    pub standard_deviation: f64,
}

pub fn summarize_u64(samples: &[u64]) -> DistributionSummary {
    assert!(!samples.is_empty(), "cannot summarize zero samples");

    let mut sorted = samples
        .iter()
        .map(|value| *value as f64)
        .collect::<Vec<_>>();

    sorted.sort_by(f64::total_cmp);

    let count = sorted.len();

    let median = if count % 2 == 0 {
        let upper = count / 2;

        (sorted[upper - 1] + sorted[upper]) / 2.0
    } else {
        sorted[count / 2]
    };

    // Nearest-rank p95, matching the methodology
    // used by the archived Iteration-4 PoC.
    let p95_index = ((count as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(count - 1);

    let mean = sorted.iter().sum::<f64>() / count as f64;

    let variance = sorted
        .iter()
        .map(|value| {
            let difference = *value - mean;

            difference * difference
        })
        .sum::<f64>()
        / count as f64;

    DistributionSummary {
        count,

        median,

        p95: sorted[p95_index],

        minimum: sorted[0],

        maximum: sorted[count - 1],

        standard_deviation: variance.sqrt(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_is_stable() {
        let summary = summarize_u64(&[1, 2, 3, 4, 5]);

        assert_eq!(summary.count, 5,);

        assert_eq!(summary.median, 3.0,);

        assert_eq!(summary.minimum, 1.0,);

        assert_eq!(summary.maximum, 5.0,);
    }
}
