"""M-1: reproducible binary-classification metrics and threshold selection."""
from __future__ import annotations
import numpy as np
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score, accuracy_score


def evaluate_predictions(y_true, y_pred):
    y_true=np.asarray(y_true,dtype=int); y_pred=np.asarray(y_pred,dtype=int)
    if len(y_true)==0 or len(y_true)!=len(y_pred):
        raise ValueError("y_true and y_pred must have the same non-zero length")
    tn,fp,fn,tp=confusion_matrix(y_true,y_pred,labels=[0,1]).ravel()
    return {"precision":float(precision_score(y_true,y_pred,zero_division=0)),
            "recall":float(recall_score(y_true,y_pred,zero_division=0)),
            "f1":float(f1_score(y_true,y_pred,zero_division=0)),
            "false_positive_rate":float(fp/(fp+tn)) if tn+fp else 0.0,
            "accuracy":float(accuracy_score(y_true,y_pred)),
            "tn":int(tn),"fp":int(fp),"fn":int(fn),"tp":int(tp)}


def choose_threshold(y_true, probabilities, candidates=None):
    """Tune only on validation labels. Maximise F1, then precision, then threshold."""
    if candidates is None: candidates=np.arange(.10,.91,.05)
    rows=[]
    for t in candidates:
        m=evaluate_predictions(y_true,(np.asarray(probabilities)>=float(t)).astype(int))
        rows.append({"threshold":float(t),**m})
    rows.sort(key=lambda r:(r["f1"],r["precision"],r["threshold"]),reverse=True)
    return rows[0]["threshold"], rows


def weighted_scores(tn, fp, fn, tp):
    """F-beta and support-weighted F1 from the four confusion counts.

    * f2 / f0_5: F-beta of the attack class. beta = 2 counts recall as twice as important as
      precision; beta = 0.5 the opposite. beta = 1 is the ordinary F1.
    * f1_weighted: the F1 of each class (normal and attack) averaged by its number of flows, as in
      scikit-learn's average="weighted". Normal traffic dominates it, so it is always high here.
    """
    def f_beta(tp_, fp_, fn_, beta):
        b2=beta*beta; d=(1+b2)*tp_+b2*fn_+fp_
        return float((1+b2)*tp_/d) if d else 0.0
    attack,normal=tp+fn,tn+fp
    total=attack+normal
    return {"f2":f_beta(tp,fp,fn,2.0),"f0_5":f_beta(tp,fp,fn,0.5),
            "f1_weighted":(attack*f_beta(tp,fp,fn,1.0)+normal*f_beta(tn,fn,fp,1.0))/total if total else 0.0}
