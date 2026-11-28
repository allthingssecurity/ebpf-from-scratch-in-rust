#!/bin/sh
# Time /products and /search on a quiet shop: straight to the backend, and
# through nginx.  Prints the median of 21 requests in ms.
for url in http://127.0.0.1:8080/products http://127.0.0.1/products \
           http://127.0.0.1:8080/search?q=red+mug http://127.0.0.1/search?q=red+mug; do
  for i in $(seq 21); do
    curl -s -o /dev/null -w "%{time_total}\n" "$url"
  done | sort -n | sed -n 11p | awk -v u="$url" '{printf "%-40s %7.2f ms\n", u, $1 * 1000}'
done
curl -s -D - -o /dev/null http://127.0.0.1:8080/products
curl -s http://127.0.0.1:8080/products | wc -c
