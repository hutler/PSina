async fn managed(app: &App, action: &str, input: &V) -> Result<V> {
    app.psina(action, input).await
}
