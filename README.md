# DDoS Defense Command Center

## Project Overview

The DDoS Defense Command Center is a final-year cybersecurity project designed to monitor network traffic in real time, identify suspicious network activity using machine learning, and support DDoS mitigation decisions.

The system integrates a pretrained Random Forest model, real-time packet capture, network traffic analysis, and Windows Firewall monitoring through a web-based dashboard.

## Project Objectives

- Investigate common DDoS attack techniques.
- Develop a real-time machine learning-based detection mechanism.
- Develop DDoS mitigation support mechanisms.
- Evaluate system performance and responsiveness.
- Recommend adaptive security improvements.

## Key Features

- Real-time network traffic monitoring
- Packets per second and HTTP requests per second
- Active network connection monitoring
- Network throughput and bandwidth visualisation
- Random Forest-based traffic classification
- Prediction confidence monitoring
- Packet capturing and advanced filtering
- PCAP recording and Wireshark analysis
- Windows Firewall log monitoring
- Threat level visualisation
- Controlled illustrative DDoS simulation

## Technologies Used

| Component | Technology |
|---|---|
| Programming Language | Python |
| Backend | FastAPI and Uvicorn |
| Frontend | HTML, CSS and JavaScript |
| Packet Capture | Scapy and Npcap |
| Network Monitoring | Psutil |
| Machine Learning | Random Forest |
| Dataset | CIC-IDS2017 |
| Packet Analysis | Wireshark |
| Operating System | Windows |

## System Architecture

Live Network Traffic
→ Packet Capture
→ Network Flow Analysis
→ Feature Extraction
→ Random Forest Classification
→ FastAPI Backend
→ Web Dashboard

## Machine Learning Model

The application integrates a pretrained Random Forest model associated with the CIC-IDS2017 dataset.

- Algorithm: Random Forest
- Learning type: Supervised learning
- Input features: 59
- Decision trees: 100
- Traffic classes: 11

The model was obtained from an external repository and was not trained locally as part of this project.

Original model source:
https://github.com/tylerjssmith/cic-ids-2017

## Installation and Setup

### Requirements

- Windows operating system
- Python
- Npcap
- Wireshark (optional)
- Required Python libraries

### Clone the Repository

```bash
git clone https://github.com/minolkavish-hash/DDoS-Defense-Command-Center.git
```

### Navigate to the Application Folder

```powershell
cd "DDoS-Defense-Command-Center/DDoS Defense App"
```

### Install Dependencies

```powershell
py -m pip install -r requirements.txt
```

### Model Setup

The pretrained model weights are not included in this repository.

Obtain the compatible model from the original source, subject to its licence, and place the model file in the models directory:

models/final_random_forest_weights.skops

The model must match the expected SHA-256 checksum.

### Start the Application

```powershell
.\run_windows.bat
```

### Access the Dashboard

Main Dashboard:
http://127.0.0.1:8000/

Simulator:
http://127.0.0.1:8000/simulator

## Testing and Evaluation

Functional testing focused on:

- Real-time network monitoring
- Packet capturing and filtering
- Machine learning model integration
- PCAP recording and Wireshark analysis
- Windows Firewall log monitoring
- Dashboard responsiveness

Independent detection accuracy and enterprise-level mitigation effectiveness have not yet been established.

## Project Limitations

- Some network features are estimated or zero-filled.
- Independent detection accuracy testing remains incomplete.
- Mitigation decisions are managed manually.
- Windows Firewall monitoring requires appropriate permissions.
- Enterprise-level scalability has not been validated.
- The visual simulator does not generate real DDoS traffic or modify actual machine learning predictions.

## Future Improvements

- Improved network feature extraction
- Independent labelled traffic evaluation
- Administrator-approved automated mitigation
- Improved detection reliability
- Enterprise-level scalability testing
- Improved firewall integration

## Ethical and Responsible Use

This project is intended for academic research, cybersecurity education and authorised network monitoring.

Testing must be conducted only in controlled environments with appropriate permission.

## Author

Minol Kavish Amantha Silva

BSc (Hons) Cyber Security

## Project Supervisor

Mr. Chandana Piyasena

## Acknowledgements

- CIC-IDS2017 Dataset
- Tyler J. S. Smith - Pretrained Model Repository
- Scapy
- FastAPI
- Npcap
- Wireshark

## Project Status

Academic Prototype - Final Year Cyber Security Project
