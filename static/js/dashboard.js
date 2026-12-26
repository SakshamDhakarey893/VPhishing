document.addEventListener("DOMContentLoaded", () => {
  // Drag-and-drop .eml upload support
  const dropzone = document.getElementById("eml-dropzone");
  const fileInput = document.getElementById("email_file");
  const fileLabel = document.getElementById("selected-file-label");

  if (dropzone && fileInput) {
    const updateLabel = (files) => {
      if (files && files.length > 0 && fileLabel) {
        fileLabel.textContent = `Selected: ${files[0].name}`;
      }
    };

    dropzone.addEventListener("click", () => fileInput.click());

    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });

    dropzone.addEventListener("dragleave", () => {
      dropzone.classList.remove("dragover");
    });

    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer && e.dataTransfer.files.length > 0) {
        fileInput.files = e.dataTransfer.files;
        updateLabel(fileInput.files);
      }
    });

    fileInput.addEventListener("change", () => updateLabel(fileInput.files));
  }

  // Threat Classification Distribution Chart (Chart.js)
  const chartCanvas = document.getElementById("threatChart");
  if (chartCanvas && typeof Chart !== "undefined") {
    const benign = Number(chartCanvas.dataset.benign || 0);
    const suspicious = Number(chartCanvas.dataset.suspicious || 0);
    const malicious = Number(chartCanvas.dataset.malicious || 0);
    const inconclusive = Number(chartCanvas.dataset.inconclusive || 0);

    new Chart(chartCanvas, {
      type: "doughnut",
      data: {
        labels: ["Benign", "Suspicious", "Malicious", "Inconclusive"],
        datasets: [
          {
            data: [benign, suspicious, malicious, inconclusive],
            backgroundColor: ["#22c55e", "#eab308", "#ef4444", "#64748b"],
            borderColor: "#111c32",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        plugins: {
          legend: {
            position: "bottom",
            labels: { color: "#cbd5e1", padding: 14 },
          },
        },
      },
    });
  }
});
