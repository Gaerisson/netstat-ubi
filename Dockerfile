FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data
WORKDIR /srv
COPY app ./app
RUN useradd -r -u 10001 netstat && mkdir /data && chown netstat /data
USER netstat
EXPOSE 8095/tcp 5514/udp
VOLUME /data
CMD ["python", "-m", "app.server"]
