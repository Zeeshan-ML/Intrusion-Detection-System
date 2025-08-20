# File: app.py
import pandas as pd
import numpy as np
import joblib
from dash import Dash, html, dcc, Input, Output, State
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import networkx as nx
from datetime import datetime

# Simulated real-time data store
real_time_data = []
prediction_history = []

# Prediction function (updated as provided)
def predict_new(data: pd.DataFrame):
    # Load components
    encoders = joblib.load("encoders.pkl")
    columns = joblib.load("feature_columns.pkl")
    scaler = joblib.load("scaler.pkl")
    model = joblib.load("logistic_model.pkl")

    # Encode categorical features, skip attack
    for col, le in encoders.items():
        if col != 'attack' and col in data.columns:
            data[col] = data[col].apply(lambda x: x if x in le.classes_ else None)
            if None in data[col].values:
                le_classes = list(le.classes_)
                le_classes.append(None)
                le.classes_ = np.array(le_classes)
            data[col] = le.transform(data[col])

    # Ensure column order
    data = data[columns]

    # Scale
    data_scaled = scaler.transform(data)

    # Predict numeric label
    prediction_encoded = model.predict(data_scaled)

    # Convert numeric label -> original string label using LabelEncoder
    le_attack = encoders['attack']  # get the attack encoder
    prediction_label = le_attack.inverse_transform(prediction_encoded)

    # Get prediction probabilities
    probabilities = model.predict_proba(data_scaled)
    # Map probabilities to the predicted label
    prob_indices = [list(le_attack.classes_).index(pred) for pred in prediction_label]
    pred_probs = [probabilities[i][idx] for i, idx in enumerate(prob_indices)]

    return prediction_label.tolist(), pred_probs

# Generate network graph
def create_network_graph(predictions):
    G = nx.Graph()
    nodes = ['Source', 'Destination', 'Service', 'Protocol']
    G.add_nodes_from(nodes)
    
    edges = [
        ('Source', 'Destination', {'weight': 0.8}),
        ('Destination', 'Service', {'weight': 0.5}),
        ('Service', 'Protocol', {'weight': 0.3})
    ]
    G.add_edges_from(edges)
    
    pos = nx.spring_layout(G)
    edge_x, edge_y = [], []
    for edge in G.edges():
        x0, y0 = pos[edge[0]]
        x1, y1 = pos[edge[1]]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])
    
    edge_trace = go.Scatter(
        x=edge_x, y=edge_y, line=dict(width=2, color='#888'),
        hoverinfo='none', mode='lines'
    )
    
    node_x, node_y = [], []
    for node in G.nodes():
        x, y = pos[node]
        node_x.append(x)
        node_y.append(y)
    
    node_trace = go.Scatter(
        x=node_x, y=node_y, mode='markers+text',
        text=list(G.nodes()), textposition="bottom center",
        marker=dict(
            size=20,
            color=['#1f77b4' if p == 'normal' else '#d62728' for p in predictions[-4:]] if predictions else ['#1f77b4']*4
        ),
        hoverinfo='text'
    )
    
    return [edge_trace, node_trace]

# Dash App
app = Dash(__name__, external_stylesheets=['https://cdn.jsdelivr.net/npm/tailwindcss@2.2.19/dist/tailwind.min.css'])
app.title = "Advanced Network Intrusion Detection Dashboard"

app.layout = html.Div(className="container mx-auto p-6 bg-gray-100 min-h-screen", children=[
    html.H1("Network Intrusion Detection Dashboard", className="text-3xl font-bold text-center text-gray-800 mb-8"),
    
    # Input Form and Visualizations
    html.Div(className="grid grid-cols-1 lg:grid-cols-3 gap-6", children=[
        # Input Form
        html.Div(className="bg-white p-6 rounded-lg shadow-lg", children=[
            html.H2("Input Network Data", className="text-xl font-semibold mb-4 text-gray-700"),
            html.Div(className="grid grid-cols-2 gap-4", children=[
                html.Div([
                    html.Label("Duration", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="duration", type="number", value=0, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Protocol Type", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="protocol_type", type="text", value="tcp", className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Service", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="service", type="text", value="http", className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Flag", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="flag", type="text", value="SF", className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Source Bytes", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="src_bytes", type="number", value=181, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Destination Bytes", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="dst_bytes", type="number", value=5450, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Wrong Fragment", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="wrong_fragment", type="number", value=0, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Hot", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="hot", type="number", value=0, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Logged In", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="logged_in", type="number", value=1, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Num Compromised", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="num_compromised", type="number", value=0, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Count", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="count", type="number", value=2, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Service Count", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="srv_count", type="number", value=2, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Serror Rate", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="serror_rate", type="number", step=0.01, value=0.0, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Srv Serror Rate", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="srv_serror_rate", type="number", step=0.01, value=0.0, className="w-full p-2 border rounded")
                ]),
                html.Div([
                    html.Label("Rerror Rate", className="block text-sm font-medium text-gray-600"),
                    dcc.Input(id="rerror_rate", type="number", step=0.01, value=0.0, className="w-full p-2 border rounded")
                ])
            ]),
            html.Button("Predict", id="predict_btn", n_clicks=0, className="w-full mt-4 bg-blue-600 text-white p-3 rounded hover:bg-blue-700 transition")
        ]),
        
        # Visualizations
        html.Div(className="lg:col-span-2 space-y-6", children=[
            # Prediction Result
            html.Div(className="bg-white p-6 rounded-lg shadow-lg", children=[
                html.H2("Prediction Result", className="text-xl font-semibold mb-4 text-gray-700"),
                html.Div(id="prediction_output", className="text-2xl font-bold text-red-600")
            ]),
            
            # Time Series and Heatmap
            html.Div(className="bg-white p-6 rounded-lg shadow-lg", children=[
                html.H2("Real-Time Analysis", className="text-xl font-semibold mb-4 text-gray-700"),
                dcc.Graph(id="time_series_chart"),
                dcc.Graph(id="heatmap_chart")
            ]),
            
            # Network Graph
            html.Div(className="bg-white p-6 rounded-lg shadow-lg", children=[
                html.H2("Network Topology", className="text-xl font-semibold mb-4 text-gray-700"),
                dcc.Graph(id="network_graph")
            ])
        ])
    ]),
    
    # Interval for real-time updates
    dcc.Interval(id="interval-component", interval=5000, n_intervals=0)
])

@app.callback(
    [Output("prediction_output", "children"),
     Output("time_series_chart", "figure"),
     Output("heatmap_chart", "figure"),
     Output("network_graph", "figure")],
    [Input("predict_btn", "n_clicks"),
     Input("interval-component", "n_intervals")],
    [State("duration", "value"),
     State("protocol_type", "value"),
     State("service", "value"),
     State("flag", "value"),
     State("src_bytes", "value"),
     State("dst_bytes", "value"),
     State("wrong_fragment", "value"),
     State("hot", "value"),
     State("logged_in", "value"),
     State("num_compromised", "value"),
     State("count", "value"),
     State("srv_count", "value"),
     State("serror_rate", "value"),
     State("srv_serror_rate", "value"),
     State("rerror_rate", "value")]
)
def update_dashboard(n_clicks, n_intervals, duration, protocol_type, service, flag, src_bytes, dst_bytes,
                    wrong_fragment, hot, logged_in, num_compromised, count, srv_count, serror_rate,
                    srv_serror_rate, rerror_rate):
    
    prediction_text = ""
    time_series_fig = go.Figure()
    heatmap_fig = go.Figure()
    network_fig = go.Figure()
    
    if n_clicks > 0:
        new_data = pd.DataFrame([{
            'duration': duration,
            'protocol_type': protocol_type,
            'service': service,
            'flag': flag,
            'src_bytes': src_bytes,
            'dst_bytes': dst_bytes,
            'wrong_fragment': wrong_fragment,
            'hot': hot,
            'logged_in': logged_in,
            'num_compromised': num_compromised,
            'count': count,
            'srv_count': srv_count,
            'serror_rate': serror_rate,
            'srv_serror_rate': srv_serror_rate,
            'rerror_rate': rerror_rate
        }])
        
        result, pred_probs = predict_new(new_data)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        real_time_data.append({
            "timestamp": timestamp,
            "prediction": result[0],
            "probability": pred_probs[0] if result[0] != "normal" else 1 - pred_probs[0],
            "src_bytes": src_bytes,
            "dst_bytes": dst_bytes
        })
        prediction_history.append(result[0])
        prediction_text = f"Prediction: {result[0]} (Probability: {pred_probs[0]:.2%})"
    
    # Time Series Plot
    if real_time_data:
        df = pd.DataFrame(real_time_data)
        time_series_fig = make_subplots(rows=2, cols=1, shared_xaxes=True,
                                       subplot_titles=("Prediction Probability Over Time", "Traffic Volume"))
        time_series_fig.add_trace(
            go.Scatter(x=df["timestamp"], y=df["probability"], mode="lines+markers", name="Probability",
                      line=dict(color="#1f77b4" if df["prediction"].iloc[-1] == "normal" else "#d62728")),
            row=1, col=1
        )
        time_series_fig.add_trace(
            go.Scatter(x=df["timestamp"], y=df["src_bytes"], mode="lines", name="Source Bytes", line=dict(color="#ff7f0e")),
            row=2, col=1
        )
        time_series_fig.add_trace(
            go.Scatter(x=df["timestamp"], y=df["dst_bytes"], mode="lines", name="Destination Bytes", line=dict(color="#2ca02c")),
            row=2, col=1
        )
        time_series_fig.update_layout(height=500, showlegend=True, title_text="Real-Time Network Analysis")
    
    # Heatmap
    if real_time_data:
        df = pd.DataFrame(real_time_data)
        heatmap_data = pd.pivot_table(df, values="probability", index="prediction", columns="timestamp", fill_value=0)
        heatmap_fig = px.imshow(heatmap_data, title="Anomaly Score Heatmap", color_continuous_scale="RdBu_r")
        heatmap_fig.update_layout(height=300)
    
    # Network Graph
    network_traces = create_network_graph(prediction_history)
    network_fig = go.Figure(data=network_traces,
                           layout=go.Layout(
                               title="Network Topology",
                               showlegend=False,
                               hovermode="closest",
                               margin=dict(b=20,l=5,r=5,t=40),
                               xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                               yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                               height=400
                           ))
    
    return prediction_text, time_series_fig, heatmap_fig, network_fig

if __name__ == "__main__":
    app.run(debug=True)