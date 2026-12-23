FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS server
RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends apache2=2.4.66-2ubuntu2.10 libapache2-mod-auth-openidc=2.4.18.1-1 ca-certificates=20261130ubuntu0.26.04.1 diffutils=1:3.12-1ubuntu0.1 && rm -rf /var/lib/apt/lists/* /usr/bin/pebble && a2enmod headers proxy proxy_http auth_openidc && install -d -m 0700 -o 33 -g 33 /var/lib/gateway
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /gateway .
FROM server
COPY --from=build /gateway /usr/local/bin/gateway
USER 33:33
VOLUME /var/lib/gateway
ENTRYPOINT ["gateway"]
CMD ["lab"]
