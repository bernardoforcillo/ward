# Verify Ward with AWS S3 or Google Cloud Storage

The smoke test writes two check snapshots and a named baseline to a new child
prefix. It reads them back and compares the checks. The objects remain available
for inspection. Use a private test bucket or prefix and configure expiration as
needed. The test scans Ward's Cargo.lock and requests advisory data from OSV.

## Google Cloud Storage from a terminal

Use a Cloud Storage HMAC key for a service account with access to the test
bucket. Configure the HMAC access ID and secret in a dedicated AWS CLI profile
named `ward-gcs` through your usual credential setup. The service account needs
object listing, creation and retrieval. Run from the Ward repository root with
Ward v0.4.0 or later, AWS CLI v2 and jq on PATH.

```sh
AWS_PROFILE=ward-gcs \
AWS_DEFAULT_REGION=us-east-1 \
AWS_ENDPOINT_URL_S3=https://storage.googleapis.com \
AWS_REQUEST_CHECKSUM_CALCULATION=when_required \
AWS_RESPONSE_CHECKSUM_VALIDATION=when_required \
WARD_CHECKS_S3=s3://YOUR_GCS_BUCKET/ward-tests \
bash examples/gcb/check-storage.sh
```

The `s3://` URI is the addressing format consumed by Ward and AWS CLI.
The endpoint directs requests to Cloud Storage's XML API. The AWS CLI region
above is a signing setting and does not change the Google bucket location.

## Google Cloud Build with AWS S3

Store the AWS access key ID and secret access key in Google Secret Manager as
`ward-s3-access-key` and `ward-s3-secret-key`. Grant the Cloud Build service
account Secret Manager accessor on those two secrets. Use AWS credentials scoped
to listing the test prefix and getting and putting its objects.

```sh
gcloud builds submit --project YOUR_GCP_PROJECT --config examples/gcb/cloudbuild.yaml \
  --substitutions _STORAGE=s3://YOUR_AWS_BUCKET/ward-tests,_REGION=YOUR_AWS_REGION
```

## Google Cloud Build with Google Cloud Storage

Use the GCS HMAC access ID and secret as the two Secret Manager values, with
the same access grants for the Cloud Build service account.

```sh
gcloud builds submit --project YOUR_GCP_PROJECT --config examples/gcb/cloudbuild.yaml \
  --substitutions _STORAGE=s3://YOUR_GCS_BUCKET/ward-tests,_ENDPOINT=https://storage.googleapis.com
```

Use separate secret names for the two providers with the
`_ACCESS_KEY_SECRET` and `_SECRET_KEY_SECRET` substitutions if both tests share
a Google project. For AWS setups using temporary credentials, pass the AWS
session token from Secret Manager alongside the two key values. If the AWS
account already uses federation, prefer its short-lived credentials for the
build rather than creating long-lived keys for this test.

## Native Google Cloud Storage with a service account

Use a Ward build that includes the native GCS backend and set `WARD_CHECKS_GCS`. This backend uses OAuth through
Application Default Credentials, including the service account attached to
Cloud Build. It does not need AWS CLI, HMAC keys or Secret Manager. Give the
build service account permission to list and read objects, create check
objects and replace the baseline on the test bucket. The
`roles/storage.objectUser` role on a dedicated test bucket covers these
operations. For `CLOUD_LOGGING_ONLY`, grant the build service account
`roles/logging.logWriter` in the project.

Use an existing container image built from the `gcs-smoke` Docker target.
Pass its registry reference in `_WARD_IMAGE`, preferably pinned by digest.
It must include Ward with native GCS support, jq and the smoke-test entrypoint.
Give the build service account pull access if the registry is private.

```sh
gcloud builds submit --project YOUR_GCP_PROJECT \
  --service-account projects/YOUR_GCP_PROJECT/serviceAccounts/BUILD_SA_EMAIL \
  --config examples/gcb/cloudbuild-gcs.yaml \
  --substitutions _WARD_IMAGE=REGISTRY/PATH/ward-gcs-smoke@sha256:DIGEST,_STORAGE=gs://YOUR_GCS_BUCKET/ward-tests
```

Cloud Build pulls the image and runs the test in one step. The submitted
workspace supplies the target `Cargo.lock`. The build service account supplies
GCS credentials. Ward 0.4.0 predates the native GCS backend.

For a local test, use `gcloud auth application-default login` and run the
same smoke test with the new Ward binary on PATH.

```sh
WARD_CHECKS_GCS=gs://YOUR_GCS_BUCKET/ward-tests bash examples/gcb/check-storage.sh
```

Use one check backend per process. Unset `WARD_CHECKS_S3` and
`WARD_CHECKS_DIR` when switching to native GCS.

The native backend supports the metadata service and ADC files containing an
authorized user or service-account credentials. An external-account ADC file
for workload identity federation outside Google Cloud is outside this backend's
supported credential types.
