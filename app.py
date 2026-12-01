"""Small Flask web interface for PassCheck. Run: python app.py  then open http://127.0.0.1:5000
Runs locally only - do not deploy it publicly, because it receives passwords."""
from flask import Flask, jsonify, request

from passcheck import breach_count, evaluate

app = Flask(__name__)

PAGE = """<!DOCTYPE html><html><head><meta charset="UTF-8"><title>PassCheck</title>
<style>body{font-family:Arial;background:#0f172a;color:#e2e8f0;display:flex;justify-content:center;padding-top:80px}
.box{width:480px;background:#1e293b;padding:30px;border-radius:12px}
input{width:100%;padding:12px;border:none;border-radius:8px;margin:12px 0;box-sizing:border-box}
button{width:100%;padding:12px;border:none;border-radius:8px;background:#22c55e;font-weight:bold;cursor:pointer}
#bar{height:10px;border-radius:5px;background:#334155;margin-top:16px}#fill{height:10px;border-radius:5px;width:0}</style></head>
<body><div class="box"><h2>PassCheck</h2><p>Check your password strength and breach status.</p>
<input id="pw" type="password" placeholder="Enter password">
<button onclick="go()">Check</button><div id="bar"><div id="fill"></div></div><div id="out" style="margin-top:16px"></div></div>
<script>
async function go(){
 const r=await fetch("/check",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:document.getElementById("pw").value})});
 const d=await r.json();
 const f=document.getElementById("fill");f.style.width=d.score+"%";f.style.background=d.score<50?"#ef4444":d.score<70?"#eab308":"#22c55e";
 let breach=d.breaches===-1?"Breach check unavailable.":d.breaches===0?"Not found in known breaches.":"Found "+d.breaches.toLocaleString()+" times in breaches!";
 document.getElementById("out").innerHTML="<b>"+d.label+"</b> ("+d.score+"/100, "+d.entropy+" bits)<br>"+breach+"<ul>"+d.tips.map(t=>"<li>"+t+"</li>").join("")+"</ul>";
}
</script></body></html>"""


@app.route("/")
def home():
    return PAGE


@app.route("/check", methods=["POST"])
def check():
    password = (request.get_json(silent=True) or {}).get("password", "")
    result = evaluate(password)
    result["breaches"] = breach_count(password) if password else 0
    return jsonify(result)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
