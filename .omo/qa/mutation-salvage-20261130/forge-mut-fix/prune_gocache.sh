#!/bin/bash
while true; do
  sleep 1800  # 30 min
  echo "$(date): Pruning gocaches..."
  for d in /var/tmp/forge-mut-fix/gocache-*; do
    if [ -d "$d" ]; then
      find "$d" -type f -size +20M -mmin +10 -delete 2>/dev/null
    fi
  done
  df -h /var/tmp | tail -1
done
