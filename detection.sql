SELECT minute/15*15 AS bucket_minute, account, source,
SUM(CASE WHEN event_id=4625 THEN 1 ELSE 0 END) AS failures,
MAX(privileged) AS privileged
FROM auth GROUP BY bucket_minute,account,source
HAVING failures>=5 OR (privileged=1 AND failures>=3)
ORDER BY failures DESC,bucket_minute;
