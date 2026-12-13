use kxprov_api::JobRef;

#[test]
fn apply_success_body_is_job_id_only() {
    let body = JobRef {
        job_id: "job-1".into(),
    };
    let value = serde_json::to_value(&body).unwrap();
    let obj = value.as_object().unwrap();
    assert_eq!(obj.len(), 1);
    assert_eq!(obj.get("job_id").unwrap(), "job-1");
}
