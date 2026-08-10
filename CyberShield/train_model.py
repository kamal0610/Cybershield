from sklearn.tree import DecisionTreeClassifier
import pickle

X = [
    [20,1,0],
    [25,1,1],
    [80,0,4],
    [100,0,5],
    [45,1,0],
    [90,0,3],
    [60,0,2],
    [30,1,1],
    [70,0,4],
    [35,1,0]
]

y = [0,0,1,1,0,1,1,0,1,0]

model = DecisionTreeClassifier()
model.fit(X, y)

with open("phishing_model.pkl", "wb") as f:
    pickle.dump(model, f)

print("Model Trained Successfully")