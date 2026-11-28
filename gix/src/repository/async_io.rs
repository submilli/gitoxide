//! Asynchronous repository operations backed by an injectable [`BlockingExecutor`](crate::BlockingExecutor).
//!
//! When an executor is configured on [`crate::open::Options::blocking_executor()`], CPU- and
//! filesystem-intensive repository operations offload onto that executor automatically. When `None`
//! is configured, they run inline.
use std::sync::Arc;

use crate::{BlockingExecutor, BlockingPool, Repository, ThreadSafeRepository};

impl ThreadSafeRepository {
    /// Return the configured [`BlockingExecutor`], if any (`None` runs blocking work inline).
    pub fn blocking_executor(&self) -> Option<&Arc<dyn BlockingExecutor>> {
        self.linked_worktree_options.blocking_executor.executor()
    }

    /// Return the internal [`BlockingPool`] handle.
    pub fn blocking_pool(&self) -> BlockingPool {
        self.linked_worktree_options.blocking_executor.clone()
    }

    /// Configure or clear the [`BlockingExecutor`] used by async operations on this repository.
    pub fn with_blocking_executor(mut self, executor: impl Into<Option<Arc<dyn BlockingExecutor>>>) -> Self {
        self.linked_worktree_options.blocking_executor = BlockingPool::from_option(executor.into());
        self
    }

    /// Replace the [`BlockingExecutor`] used by async operations on this repository in place.
    pub fn set_blocking_executor(&mut self, executor: impl Into<Option<Arc<dyn BlockingExecutor>>>) {
        self.linked_worktree_options.blocking_executor = BlockingPool::from_option(executor.into());
    }
}

impl Repository {
    /// Return the configured [`BlockingExecutor`], if any (`None` runs blocking work inline).
    pub fn blocking_executor(&self) -> Option<&Arc<dyn BlockingExecutor>> {
        self.options.blocking_executor.executor()
    }

    /// Return the internal [`BlockingPool`] handle.
    pub fn blocking_pool(&self) -> BlockingPool {
        self.options.blocking_executor.clone()
    }

    /// Configure or clear the [`BlockingExecutor`] used by async operations on this repository.
    pub fn with_blocking_executor(mut self, executor: impl Into<Option<Arc<dyn BlockingExecutor>>>) -> Self {
        self.options.blocking_executor = BlockingPool::from_option(executor.into());
        self
    }

    /// Replace the [`BlockingExecutor`] used by async operations on this repository in place.
    pub fn set_blocking_executor(&mut self, executor: impl Into<Option<Arc<dyn BlockingExecutor>>>) {
        self.options.blocking_executor = BlockingPool::from_option(executor.into());
    }
}

#[cfg(feature = "parallel")]
mod parallel_async {
    use std::path::PathBuf;

    use gix_hash::ObjectId;

    use crate::{ObjectDetached, Repository, Result, ThreadSafeRepository};

    impl ThreadSafeRepository {
        /// Asynchronously open a Git repository at `path` with `options`, offloading filesystem
        /// work onto `options`'s configured [`BlockingExecutor`](crate::BlockingExecutor) (or
        /// running inline if none was configured).
        pub async fn open_opts_async(path: impl Into<PathBuf>, options: crate::open::Options) -> Result<Self> {
            let path = path.into();
            let pool = options.blocking_executor.clone();
            pool.run_result(move || Self::open_opts(path, options)).await
        }

        /// Run `work` with a thread-local [`Repository`] on this repository's configured
        /// [`BlockingExecutor`](crate::BlockingExecutor) (or inline if none is configured).
        pub async fn run_blocking<T, F>(&self, work: F) -> Result<T>
        where
            T: Send + 'static,
            F: FnOnce(&Repository) -> T + Send + 'static,
        {
            let repo = self.clone();
            self.blocking_pool()
                .run(move || {
                    let local = repo.to_thread_local();
                    work(&local)
                })
                .await
        }

        /// Run fallible `work` with a thread-local [`Repository`] on this repository's configured
        /// [`BlockingExecutor`](crate::BlockingExecutor) (or inline if none is configured).
        pub async fn try_run_blocking<T, F>(&self, work: F) -> Result<T>
        where
            T: Send + 'static,
            F: FnOnce(&Repository) -> Result<T> + Send + 'static,
        {
            let repo = self.clone();
            self.blocking_pool()
                .run_result(move || {
                    let local = repo.to_thread_local();
                    work(&local)
                })
                .await
        }

        /// Asynchronously look up and decode the object identified by `id`.
        pub async fn find_object_async(&self, id: ObjectId) -> Result<ObjectDetached> {
            self.try_run_blocking(move |repo| Ok(repo.find_object(id)?.detach()))
                .await
        }

        /// Asynchronously look up the object header (kind and size) for `id` without inflating its body.
        pub async fn find_header_async(&self, id: ObjectId) -> Result<gix_odb::find::Header> {
            self.try_run_blocking(move |repo| repo.find_header(id)).await
        }

        /// Asynchronously return `true` if the object `id` exists in this repository's ODB.
        pub async fn has_object_async(&self, id: ObjectId) -> Result<bool> {
            self.run_blocking(move |repo| repo.has_object(id)).await
        }

        /// Asynchronously write a blob object into this repository's ODB and return its [`ObjectId`].
        pub async fn write_blob_async(&self, data: Vec<u8>) -> Result<ObjectId> {
            self.try_run_blocking(move |repo| Ok(repo.write_blob(data)?.detach()))
                .await
        }

        /// Asynchronously write `object` into this repository's ODB and return its [`ObjectId`].
        pub async fn write_object_async<O>(&self, object: O) -> Result<ObjectId>
        where
            O: gix_object::WriteTo + Send + 'static,
        {
            self.try_run_blocking(move |repo| Ok(repo.write_object(object)?.detach()))
                .await
        }

        /// Asynchronously find the reference with `name` (failing if not found).
        pub async fn find_reference_async(&self, name: impl Into<String>) -> Result<gix_ref::Reference> {
            let name = name.into();
            self.try_run_blocking(move |repo| Ok(repo.find_reference(&name)?.detach()))
                .await
        }

        /// Asynchronously try to find the reference with `name`.
        pub async fn try_find_reference_async(&self, name: impl Into<String>) -> Result<Option<gix_ref::Reference>> {
            let name = name.into();
            self.try_run_blocking(move |repo| Ok(repo.try_find_reference(&name)?.map(crate::Reference::detach)))
                .await
        }

        /// Asynchronously create or update a direct reference pointing to `target`.
        pub async fn reference_async(
            &self,
            name: impl Into<String>,
            target: ObjectId,
            previous: gix_ref::transaction::PreviousValue,
            log_message: impl Into<String>,
        ) -> Result<gix_ref::Reference> {
            let name = name.into();
            let log_message = log_message.into();
            self.try_run_blocking(move |repo| {
                Ok(repo.reference(name, target, previous, log_message)?.detach())
            })
            .await
        }

        /// Asynchronously read the repository's shallow boundary commits, if any.
        pub async fn shallow_commits_async(&self) -> Result<Option<crate::shallow::Commits>> {
            self.try_run_blocking(Repository::shallow_commits).await
        }
    }
}
