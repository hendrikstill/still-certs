# Ship as a single self-contained binary

still-certs is delivered as one self-contained binary (CA, ACME server, API, web UI and audit), so it can run as a systemd service on RHEL 9/10 and as a container on Kubernetes. We chose this over a set of microservices or a hard dependency on external infrastructure so that it is easy to operate and install anywhere. Embedded SQLite is for evaluation and development only; PostgreSQL is required in production. Other external components (e.g. Elasticsearch as an **Audit Sink**) remain optional.
