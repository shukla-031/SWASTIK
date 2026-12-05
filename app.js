const es = new EventSource("/events");
es.onmessage = (e) => {
  const a = JSON.parse(e.data);
  const tr = document.createElement("tr");
  tr.className = a.severity;
  tr.innerHTML = `<td>${a.time}</td><td>${a.src}</td><td>${a.target}</td>
                  <td>${a.attack}</td><td>${a.stage}</td><td>${a.severity}</td>`;
  document.querySelector("#alerts tbody").prepend(tr);
};

setInterval(async () => {
  const s = await (await fetch("/api/stats")).json();
  // yahan stage counters aur Chart.js bar chart update karein
}, 2000);