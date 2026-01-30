# utils.py
import os
import json
import shutil
from androguard.core.bytecodes.apk import APK
from PIL import Image
import io
import base64
import numpy as np
import librosa
import magic
import hashlib
from pathlib import Path

def unpack_apk(apk_path, out_dir):
    """
    Use androguard to extract files and manifest.
    """
    a = APK(apk_path)
    # write manifest
    with open(os.path.join(out_dir, "AndroidManifest.xml"), "w", encoding="utf-8") as f:
        f.write(a.get_android_manifest_xml().toxml() if hasattr(a, "get_android_manifest_xml") else a.get_manifest())

    # extract files
    for fname in a.get_files():
        content = a.get_file(fname)
        fp = Path(out_dir) / fname
        fp.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(fp, "wb") as of:
                of.write(content)
        except Exception:
            pass

def quick_rules_prescan(apk_path):
    """
    Very simple rules: check package name blacklist, suspicious permissions, file entropy of classes.dex
    Returns dict with 'reject' flag.
    """
    a = APK(apk_path)
    package = a.get_package()
    # example blacklist (extend with your own)
    blacklist = ["com.bad.malicious", "com.evil.sample"]
    if package in blacklist:
        return {"reject": True, "reason": "blacklisted package"}
    # classes.dex entropy check
    try:
        dex = a.get_file("classes.dex")
        if dex:
            import math
            byte_counts = [0]*256
            for b in dex:
                byte_counts[b if isinstance(b, int) else ord(b)] += 1
            probs = [p/len(dex) for p in byte_counts if p>0]
            entropy = -sum(p * math.log2(p) for p in probs)
            if entropy > 7.5:
                # high entropy may indicate obfuscation / packed
                return {"reject": False, "entropy": entropy}
    except Exception:
        pass
    return {"reject": False}

def extract_resources(unpack_dir):
    """
    Walk unpacked dir and collect images (.png, .jpg) and audio (.mp3, .wav).
    Return list of file paths.
    """
    res = []
    exts = {".png", ".jpg", ".jpeg", ".gif", ".wav", ".mp3", ".ogg"}
    for root, _, files in os.walk(unpack_dir):
        for f in files:
            if Path(f).suffix.lower() in exts:
                res.append(os.path.join(root, f))
    return res

def extract_static_features(unpack_dir):
    """
    Parse manifest (permissions), read strings, file sizes.
    """
    feats = {}
    # find AndroidManifest.xml
    man = None
    for root, _, files in os.walk(unpack_dir):
        for f in files:
            if f.lower().endswith("androidmanifest.xml") or f.lower().endswith("manifest"):
                man = os.path.join(root, f)
                break
        if man: break
    perms = []
    if man:
        # naive parse: search for "android.permission"
        with open(man, "r", encoding="utf-8", errors="ignore") as fh:
            txt = fh.read()
            perms = list(set([t for t in txt.split() if "permission" in t]))
    feats["permissions"] = perms
    # sizes
    sizes = []
    for root, _, files in os.walk(unpack_dir):
        for f in files:
            path = os.path.join(root, f)
            try:
                sizes.append(os.path.getsize(path))
            except:
                pass
    feats["file_count"] = sum(1 for _ in os.walk(unpack_dir))
    feats["avg_size"] = float(np.mean(sizes)) if sizes else 0
    return feats

def compute_precomputed_features(unpack_dir, resources, static_feats):
    """
    Example cheap features:
     - entropy of strings
     - number of permissions one-hot (simple count)
     - sum sizes
     - MFCC summary for audio files
     - LSB score stub for images
    """
    feats = {}
    # permission count
    feats["perm_count"] = len(static_feats.get("permissions", []))
    # avg file size
    feats["avg_size"] = static_feats.get("avg_size", 0)
    # extract audio MFCC summary
    mfcc_means = []
    for r in resources:
        ext = Path(r).suffix.lower()
        if ext in [".wav", ".mp3", ".ogg"]:
            try:
                y, sr = librosa.load(r, sr=22050, mono=True, duration=10.0)
                mfcc = librosa.feature.mfcc(y=y, sr=sr, n_mfcc=13)
                mfcc_means.append(np.mean(mfcc, axis=1).tolist())
            except Exception:
                pass
    feats["mfcc_summary"] = np.mean(mfcc_means, axis=0).tolist() if mfcc_means else [0]*13
    # LSB score (approx): check number of images with low variance LSB (indicating stego)
    lsb_scores = []
    for r in resources:
        ext = Path(r).suffix.lower()
        if ext in [".png", ".jpg", ".jpeg"]:
            try:
                im = Image.open(r).convert("L")
                arr = np.array(im)
                lsb = np.mean(arr & 1)
                lsb_scores.append(float(lsb))
            except Exception:
                pass
    feats["lsb_avg"] = float(np.mean(lsb_scores)) if lsb_scores else 0.0
    # trailing data flag example: check apk file end bytes after last zip central directory (approx)
    feats["trailing_data_flag"] = 0  # stub; advanced parse possible
    return feats

def save_metadata(base_dir, name, obj):
    p = Path(base_dir) / name
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
