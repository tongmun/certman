FROM alpine:3.21 AS roots
FROM scratch
COPY --from=roots /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY artifacts/backend/certman /certman
ENV CERTMAN_CONFIG=/run/certman/config.json
USER 65532:65532
ENTRYPOINT ["/certman"]
CMD ["serve"]
