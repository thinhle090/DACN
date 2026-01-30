import tkinter as tk
from tkinter import messagebox

root = tk.Tk()
root.title("Test GUI")
root.geometry("400x300")

label = tk.Label(root, text="GUI Test - Nếu bạn thấy cửa sổ này thì GUI hoạt động!", font=("Arial", 12))
label.pack(pady=50)

def show_message():
    messagebox.showinfo("Test", "Button clicked!")

button = tk.Button(root, text="Click me", command=show_message, bg="#4CAF50", fg="white", font=("Arial", 12))
button.pack(pady=20)

root.mainloop()

