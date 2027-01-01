//! Native Google Cloud Storage transport for the shared check store.

use std::{io, io::ErrorKind};

use futures_util::TryStreamExt;
use object_store::{ObjectStore, gcp::GoogleCloudStorageBuilder, path::Path};
use tokio::runtime::{Builder, Runtime};

pub(super) struct GcsChecks {
    client: Box<dyn ObjectStore>,
    runtime: Runtime,
    prefix: Path,
}

impl GcsChecks {
    pub(super) fn open(bucket: &str, prefix: &str) -> io::Result<Self> {
        let prefix = Path::parse(prefix).map_err(invalid_path)?;
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let client = {
            let _context = runtime.enter();
            let mut builder = GoogleCloudStorageBuilder::new().with_bucket_name(bucket);
            match std::env::var("GOOGLE_APPLICATION_CREDENTIALS") {
                Ok(path) => builder = builder.with_application_credentials(path),
                Err(std::env::VarError::NotPresent) => {}
                Err(error) => return Err(io::Error::new(ErrorKind::InvalidInput, error)),
            }
            builder.build().map_err(storage_error)?
        };
        Ok(Self {
            client: Box::new(client),
            runtime,
            prefix,
        })
    }

    fn key(&self, name: &str) -> io::Result<Path> {
        let path = if self.prefix.as_ref().is_empty() {
            name.to_owned()
        } else {
            format!("{}/{}", self.prefix, name)
        };
        Path::parse(path.trim_end_matches('/')).map_err(invalid_path)
    }

    pub(super) fn entries(&self, directory: &str) -> io::Result<Vec<String>> {
        let prefix = self.key(directory)?;
        self.runtime.block_on(async {
            let root = self.prefix.as_ref();
            self.client
                .list(Some(&prefix))
                .try_filter_map(|object| async move {
                    let key = object.location.as_ref();
                    let relative = if root.is_empty() {
                        Some(key)
                    } else {
                        key.strip_prefix(root).and_then(|s| s.strip_prefix('/'))
                    };
                    Ok(relative
                        .filter(|s| s.starts_with(directory))
                        .map(str::to_owned))
                })
                .try_collect()
                .await
                .map_err(storage_error)
        })
    }

    pub(super) fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        let key = self.key(name)?;
        self.runtime.block_on(async {
            let result = self.client.get(&key).await.map_err(storage_error)?;
            Ok(result.bytes().await.map_err(storage_error)?.to_vec())
        })
    }

    pub(super) fn write(&self, name: &str, content: &[u8]) -> io::Result<()> {
        let key = self.key(name)?;
        self.runtime.block_on(async {
            self.client
                .put(&key, content.to_vec().into())
                .await
                .map_err(storage_error)?;
            Ok(())
        })
    }
}

fn invalid_path(error: object_store::path::Error) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, error)
}

fn storage_error(error: object_store::Error) -> io::Error {
    let kind = match error {
        object_store::Error::NotFound { .. } => ErrorKind::NotFound,
        object_store::Error::PermissionDenied { .. }
        | object_store::Error::Unauthenticated { .. } => ErrorKind::PermissionDenied,
        _ => ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use object_store::memory::InMemory;

    #[test]
    fn lists_prefixed_history_and_replaces_baseline() {
        let store = GcsChecks {
            client: Box::new(InMemory::new()),
            runtime: Builder::new_current_thread().enable_all().build().unwrap(),
            prefix: Path::parse("ward/project").unwrap(),
        };
        assert_eq!(
            store.read("base/main.json").unwrap_err().kind(),
            ErrorKind::NotFound
        );
        store.write("base/main.json", b"first").unwrap();
        store.write("base/main.json", b"second").unwrap();
        store.write("history/check.json", b"check").unwrap();
        assert_eq!(store.read("base/main.json").unwrap(), b"second");
        assert_eq!(store.entries("base/").unwrap(), ["base/main.json"]);
        assert_eq!(store.entries("history/").unwrap(), ["history/check.json"]);
    }
}
