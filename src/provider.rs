use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

/// Registers the `gcs` disk: its settings from the environment and the [`Gcs`](crate::Gcs) service. Add it in
/// `src/app.rs`:
///
/// ```no_run
/// # use laravel::Application;
/// Application::configure().with_providers(|providers| {
///     providers.add(laravel_gcs::GoogleCloudStorageServiceProvider);
/// });
/// ```
pub struct GoogleCloudStorageServiceProvider;

impl ServiceProvider for GoogleCloudStorageServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));
    }
}
