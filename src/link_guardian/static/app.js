const form = document.querySelector("#analysis-form");
const input = document.querySelector("#url");
const status = document.querySelector("#form-status");
const resultPanel = document.querySelector("#result");
const submitButton = form.querySelector("button");

const verdictLabels = {
  low_risk: "Низкий наблюдаемый риск",
  suspicious: "Подозрительная ссылка",
  high_risk: "Высокий риск",
};

function renderResult(data) {
  document.querySelector("#score").textContent = String(data.risk_score);
  document.querySelector("#verdict").textContent = verdictLabels[data.verdict] || data.verdict;
  document.querySelector("#analyzed-url").textContent = data.submitted_url;
  document.querySelector("#disclaimer").textContent = data.disclaimer;

  const reasons = document.querySelector("#reasons");
  reasons.replaceChildren();
  for (const reason of data.reasons) {
    const item = document.createElement("li");
    const delta = document.createElement("span");
    delta.className = `delta ${reason.score_delta > 0 ? "positive" : ""}`;
    delta.textContent = reason.score_delta > 0 ? `+${reason.score_delta}` : String(reason.score_delta);
    const message = document.createElement("span");
    message.textContent = reason.message;
    item.append(delta, message);
    reasons.append(item);
  }

  resultPanel.className = `panel result ${data.verdict.replace("_", "-")}`;
  resultPanel.hidden = false;
  resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  status.textContent = "";
  submitButton.disabled = true;
  submitButton.textContent = "Проверяем…";

  try {
    const response = await fetch("/api/v1/analyses", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: input.value }),
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(response.status === 422 ? "Введите корректный HTTP(S) URL." : data.detail);
    }
    renderResult(data);
  } catch (error) {
    status.textContent = error.message || "Не удалось выполнить анализ.";
  } finally {
    submitButton.disabled = false;
    submitButton.textContent = "Анализировать";
  }
});
