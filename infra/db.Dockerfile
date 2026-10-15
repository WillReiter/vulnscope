# Official postgres:16 via the AWS public mirror (avoids Docker Hub auth/rate limits),
# plus pgvector from the PGDG apt repo the image already has configured.
FROM public.ecr.aws/docker/library/postgres:16
RUN apt-get update \
 && apt-get install -y --no-install-recommends postgresql-16-pgvector \
 && rm -rf /var/lib/apt/lists/*
