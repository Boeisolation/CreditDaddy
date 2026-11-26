FROM alpine:3.21

WORKDIR /app

RUN apk add --no-cache nodejs tzdata ca-certificates gcompat \
    && cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime \
    && echo "Asia/Shanghai" > /etc/timezone

COPY package.json /app/package.json
COPY bin /app/bin
COPY src /app/src
COPY ms/modelscope-daily.js /app/ms/modelscope-daily.js
COPY ms/modelscope-login.js /app/ms/modelscope-login.js
COPY ms/refresh-ms-cookie.mjs /app/ms/refresh-ms-cookie.mjs

RUN chmod +x /app/bin/creditdaddy.js

EXPOSE 47860

CMD ["sh", "-c", "exec node /app/bin/creditdaddy.js daemon --host 0.0.0.0 --port 47860"]
