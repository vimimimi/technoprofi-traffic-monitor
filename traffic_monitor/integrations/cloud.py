"""
Задание 3 (б): интеграция с облачными сервисами AWS и Azure —
выгрузка отчётов и журнала аудита в облачное хранилище (S3 / Azure Blob Storage).

AWS:   AWS_S3_BUCKET (+ стандартные учётные данные AWS: переменные AWS_ACCESS_KEY_ID/... или роль)
Azure: AZURE_STORAGE_CONNECTION_STRING, AZURE_BLOB_CONTAINER
"""
import os
from datetime import datetime, timezone


def _object_name(path, prefix="traffic-monitor"):
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{prefix}/{ts}/{os.path.basename(path)}"


class AwsS3Uploader:
    def __init__(self, bucket):
        import boto3
        self.bucket, self.client = bucket, boto3.client("s3")

    def upload(self, path):
        key = _object_name(path)
        self.client.upload_file(path, self.bucket, key, ExtraArgs={"ServerSideEncryption": "AES256"})
        return f"s3://{self.bucket}/{key}"


class AzureBlobUploader:
    def __init__(self, connection_string, container):
        from azure.storage.blob import BlobServiceClient
        self.container = BlobServiceClient.from_connection_string(connection_string).get_container_client(container)

    def upload(self, path):
        name = _object_name(path)
        with open(path, "rb") as f:
            self.container.upload_blob(name, f, overwrite=True)
        return f"azure://{self.container.container_name}/{name}"


def uploaders_from_env():
    result = []
    if os.getenv("AWS_S3_BUCKET"):
        result.append(AwsS3Uploader(os.environ["AWS_S3_BUCKET"]))
    if os.getenv("AZURE_STORAGE_CONNECTION_STRING") and os.getenv("AZURE_BLOB_CONTAINER"):
        result.append(AzureBlobUploader(os.environ["AZURE_STORAGE_CONNECTION_STRING"],
                                        os.environ["AZURE_BLOB_CONTAINER"]))
    return result
