from pathlib import Path
import csv,json,sqlite3,random,math,zipfile
from datetime import datetime,timedelta,timezone
import numpy as np
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix, roc_auc_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.dummy import DummyClassifier

OUT=Path(__file__).resolve().parent if Path(__file__).name=="analyze.py" else Path.cwd()/"dist/work-samples/cyber-analytics"
OUT.mkdir(parents=True,exist_ok=True)
def write_csv(name,rows):
    with (OUT/name).open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader();w.writerows(rows)
def dollars(x): return round(x,2)
# Independent fictional incident; dates are relative scenario day, UTC.
timeline=[
{"time":"Day 1 08:05","event":"User reports suspicious attachment","source":"Help desk ticket","assessment":"Claim notification; attachment origin not independently validated"},
{"time":"Day 1 08:42","event":"File-access interruptions reported","source":"Operations incident ticket","assessment":"Reported business impact, not attribution"},
{"time":"Day 1 09:10","event":"Security team isolates affected endpoint","source":"Incident response record","assessment":"Containment action; extent of compromise still unknown"},
{"time":"Day 1 11:30","event":"Application outage confirmed","source":"Service monitoring record","assessment":"Outage onset and duration require correlation with financial records"},
{"time":"Day 2 12:00","event":"Partial service restored","source":"Service restoration record","assessment":"Partial capacity; compare actual revenue during recovery"},
{"time":"Day 4 08:30","event":"Normal service restored","source":"Operations recovery report","assessment":"Validate recovery time and reconciliation against final records"}]
write_csv("incident_timeline.csv",timeline)
baseline=12000
daily=[("Day 1",1800,2100),("Day 2",4200,3500),("Day 3",7800,1850),("Day 4",12000,0)]
financial=[]
for day,actual,expense in daily:
    shortfall=max(baseline-actual,0); avoided=shortfall*0.35
    financial.append(dict(day=day,baseline_revenue=baseline,actual_revenue=actual,revenue_shortfall=shortfall,assumed_avoided_variable_expenses=dollars(avoided),estimated_net_contribution_shortfall=dollars(shortfall-avoided),documented_scenario_extra_expense=expense))
write_csv("incident_financial.csv",financial)
incident={k:dollars(sum(x[k] for x in financial)) for k in ["baseline_revenue","actual_revenue","revenue_shortfall","assumed_avoided_variable_expenses","estimated_net_contribution_shortfall","documented_scenario_extra_expense"]}
incident["illustrative_total_before_coverage_review"]=dollars(incident["estimated_net_contribution_shortfall"]+incident["documented_scenario_extra_expense"])
assert incident["revenue_shortfall"]==22200
# SOC: generated auth records; group identical user+source in 15-minute UTC buckets.
rng=random.Random(42); base=datetime(2026,1,1,tzinfo=timezone.utc)
logs=[]
def log(minute,account,source,failed,truth,case):
    logs.append(dict(event_time=(base+timedelta(minutes=minute)).isoformat(),minute=minute,account=account,source=source,event_id=4625 if failed else 4624,privileged=int(account.startswith("admin")),scenario_label=truth,scenario_case=case))
for i in range(2400):
    minute=rng.randrange(1440); user=f"user{rng.randrange(1,81):02}"; source=f"192.0.2.{rng.randrange(1,51)}"
    log(minute,user,source,rng.random()<0.055,0,"routine")
# Carefully bounded mock events, no real network activity.
for b,acct,sp,n,label,case in [(120,"admin01","198.51.100.10",9,1,"simulated_suspicious_cluster"),(300,"user21","198.51.100.11",7,1,"simulated_suspicious_cluster"),(600,"user48","198.51.100.12",6,1,"simulated_suspicious_cluster"),(900,"user31","198.51.100.13",3,1,"below_threshold_scenario"),(1080,"user18","203.0.113.22",6,0,"simulated_legitimate_password_reset")]:
    for i in range(n): log(b+i,acct,sp,True,label,case)
logs.sort(key=lambda x:x["minute"])
write_csv("auth_events.csv",logs)
db=sqlite3.connect(":memory:");db.execute("CREATE TABLE auth(event_time TEXT,minute INTEGER,account TEXT,source TEXT,event_id INTEGER,privileged INTEGER,scenario_label INTEGER,scenario_case TEXT)")
db.executemany("INSERT INTO auth VALUES(?,?,?,?,?,?,?,?)",[tuple(x.values()) for x in logs])
query="""SELECT minute/15*15 AS bucket_minute, account, source,
SUM(CASE WHEN event_id=4625 THEN 1 ELSE 0 END) AS failures,
MAX(privileged) AS privileged
FROM auth GROUP BY bucket_minute,account,source
HAVING failures>=5 OR (privileged=1 AND failures>=3)
ORDER BY failures DESC,bucket_minute;"""
(OUT/"detection.sql").write_text(query+"\n")
alerts=[dict(zip(["bucket_minute","account","source","failures","privileged"],row)) for row in db.execute(query)]
for a in alerts:
    a["scenario_label"]=db.execute("SELECT MAX(scenario_label) FROM auth WHERE minute/15*15=? AND account=? AND source=?",(a["bucket_minute"],a["account"],a["source"])).fetchone()[0]
write_csv("soc_alerts.csv",alerts)
actual=set((x["minute"]//15*15,x["account"],x["source"]) for x in logs if x["scenario_label"])
flagged=set((x["bucket_minute"],x["account"],x["source"]) for x in alerts)
soc=dict(events=len(logs),failures=sum(x["event_id"]==4625 for x in logs),alerts=len(alerts),tp=len(actual&flagged),fp=len(flagged-actual),fn=len(actual-flagged),precision=len(actual&flagged)/len(flagged),recall=len(actual&flagged)/len(actual))
assert (soc["tp"],soc["fp"],soc["fn"])==(3,1,1)
# Fraud analytics: synthetic independent events and probabilistic labels; no PII.
rng=np.random.default_rng(42);n=5000
amount=np.round(rng.lognormal(4.4,1.0,n),2); new_device=rng.binomial(1,.17,n); failed_auth=rng.poisson(.6,n); unusual_country=rng.binomial(1,.06,n); account_age=rng.integers(1,1800,n); daily_count=rng.poisson(3,n)
X=np.column_stack([amount,new_device,failed_auth,unusual_country,account_age,daily_count])
features=["amount","new_device","failed_auth_count","unusual_location","account_age_days","daily_transaction_count"]
z=-4.2+.003*np.minimum(amount,650)+1.35*new_device+.47*failed_auth+1.3*unusual_country+.9*(account_age<45)+.12*daily_count
p=1/(1+np.exp(-z));y=rng.binomial(1,p)
write_csv("synthetic_transactions.csv",[{"transaction_id":i+1,**{k:float(X[i,j]) for j,k in enumerate(features)},"simulated_fraud_label":int(y[i])} for i in range(n)])
# separate train, validation, and untouched test; choose threshold on validation using F1, no test tuning.
Xdev,Xtest,ydev,ytest=train_test_split(X,y,test_size=.2,random_state=42,stratify=y)
Xtrain,Xval,ytrain,yval=train_test_split(Xdev,ydev,test_size=.25,random_state=42,stratify=ydev)
model=RandomForestClassifier(n_estimators=150,max_depth=7,min_samples_leaf=12,random_state=42,class_weight="balanced_subsample")
model.fit(Xtrain,ytrain);pv=model.predict_proba(Xval)[:,1]
threshold=max(np.arange(.1,.91,.05),key=lambda t:f1_score(yval,pv>=t,zero_division=0))
pred_proba=model.predict_proba(Xtest)[:,1];pred=pred_proba>=threshold
tn,fp,fn,tp=confusion_matrix(ytest,pred,labels=[0,1]).ravel()
fraud=dict(records=n,positives=int(y.sum()),training=len(ytrain),validation=len(yval),test=len(ytest),threshold=round(float(threshold),2),precision=round(precision_score(ytest,pred,zero_division=0),4),recall=round(recall_score(ytest,pred,zero_division=0),4),f1=round(f1_score(ytest,pred,zero_division=0),4),roc_auc=round(roc_auc_score(ytest,pred_proba),4),tn=int(tn),fp=int(fp),fn=int(fn),tp=int(tp),baseline_accuracy=round(float((ytest==0).mean()),4),features=[{"name":k,"importance":round(float(v),4)} for k,v in sorted(zip(features,model.feature_importances_),key=lambda kv:-kv[1])])
assert sum([fraud["tn"],fraud["fp"],fraud["fn"],fraud["tp"]])==len(ytest)
result={"incident":incident,"timeline":timeline,"financial":financial,"soc":soc,"soc_alerts":alerts,"fraud":fraud}
(OUT/"results.json").write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps({k:result[k] for k in ("incident","soc","fraud")},indent=2))
