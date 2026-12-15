#!/usr/bin/env python3
"""
EC-ElGamal GUI Application
A complete graphical interface for Elliptic Curve ElGamal encryption/decryption
"""
import sys
import os
import json
from typing import Optional, Tuple, List, Dict, Any

# Add src to path (for direct execution from src/)
sys.path.insert(0, os.path.dirname(__file__))

from PyQt6.QtWidgets import (
    QApplication, QWidget, QMainWindow, QTabWidget, QVBoxLayout, QHBoxLayout,
    QGridLayout, QLabel, QLineEdit, QPushButton, QTextEdit, QComboBox,
    QSpinBox, QGroupBox, QFrame, QFileDialog, QMessageBox, QRadioButton,
    QButtonGroup, QFormLayout, QScrollArea, QSizePolicy
)
from PyQt6.QtCore import Qt, QSize, QByteArray
from PyQt6.QtGui import QAction, QIcon, QFont, QIntValidator, QTextOption

from ec_elgamal_core import (
    Curve, Point, CURVES, keygen, encrypt, decrypt, encrypt_text, decrypt_text,
    encode, decode, ciphertext_to_dict, ciphertext_from_dict, keys_to_dict, keys_from_dict
)


class StyledLabel(QLabel):
    """A styled label for better UI appearance"""
    def __init__(self, text: str = "", parent=None):
        super().__init__(text, parent)
        self.setFont(QFont("Segoe UI", 10))
        self.setStyleSheet("color: #555;")


class StyledButton(QPushButton):
    """A styled button with consistent appearance"""
    def __init__(self, text: str = "", parent=None):
        super().__init__(text, parent)
        self.setFont(QFont("Segoe UI", 10, QFont.Weight.Medium))
        self.setMinimumHeight(35)


class PointInputWidget(QWidget):
    """Widget for inputting a point on the curve"""
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        
        self.x_edit = QLineEdit()
        self.y_edit = QLineEdit()
        
        self.x_edit.setPlaceholderText("X")
        self.y_edit.setPlaceholderText("Y")
        self.x_edit.setMaximumWidth(100)
        self.y_edit.setMaximumWidth(100)
        
        validator = QIntValidator(0, 999999999, self)
        self.x_edit.setValidator(validator)
        self.y_edit.setValidator(validator)
        
        layout.addWidget(QLabel("Point:"))
        layout.addWidget(self.x_edit)
        layout.addWidget(QLabel(", "))
        layout.addWidget(self.y_edit)
        layout.addStretch()
    
    def get_point(self, curve: Curve) -> Optional[Point]:
        try:
            x_text = self.x_edit.text().strip()
            y_text = self.y_edit.text().strip()
            if not x_text or not y_text:
                return None
            x, y = int(x_text), int(y_text)
            p = Point(x, y)
            if curve.is_on_curve(p):
                return p
            return None
        except ValueError:
            return None
    
    def set_point(self, p: Point):
        if p.is_infinity():
            self.x_edit.setText("")
            self.y_edit.setText("")
        else:
            self.x_edit.setText(str(p.x))
            self.y_edit.setText(str(p.y))
    
    def clear(self):
        self.x_edit.clear()
        self.y_edit.clear()


class KeysTab(QWidget):
    """Tab for key generation and management"""
    def __init__(self, parent=None):
        super().__init__(parent)
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(15, 15, 15, 15)
        
        # Curve selection
        curve_group = QGroupBox("Curve Selection")
        curve_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        curve_layout = QHBoxLayout(curve_group)
        
        curve_layout.addWidget(QLabel("Curve:"))
        self.curve_combo = QComboBox()
        for name, c in CURVES.items():
            self.curve_combo.addItem(c.name, c)
        self.curve_combo.currentIndexChanged.connect(self.on_curve_changed)
        curve_layout.addWidget(self.curve_combo)
        curve_layout.addStretch()
        
        self.curve_info = QLabel()
        self.curve_info.setStyleSheet("color: #666; font-size: 9pt;")
        curve_layout.addWidget(self.curve_info)
        
        main_layout.addWidget(curve_group)
        
        # Key pair display
        keys_group = QGroupBox("Key Pair")
        keys_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        keys_layout = QFormLayout(keys_group)
        
        self.private_key_label = QLabel("[Generate a key pair]")
        self.private_key_label.setStyleSheet("font-family: monospace; background: #f5f5f5; padding: 5px;")
        keys_layout.addRow("Private Key (d):", self.private_key_label)
        
        self.public_key_label = QLabel("[Wait for generation]")
        self.public_key_label.setStyleSheet("font-family: monospace; background: #f5f5f5; padding: 5px;")
        keys_layout.addRow("Public Key (Q = d·G):", self.public_key_label)
        
        main_layout.addWidget(keys_group)
        
        # Key generation buttons
        btn_layout = QHBoxLayout()
        
        self.gen_button = StyledButton("Generate Key Pair")
        self.gen_button.clicked.connect(self.generate_keys)
        btn_layout.addWidget(self.gen_button)
        
        self.copy_priv_btn = StyledButton("Copy Private")
        self.copy_priv_btn.clicked.connect(self.copy_private_key)
        self.copy_priv_btn.setEnabled(False)
        btn_layout.addWidget(self.copy_priv_btn)
        
        self.copy_pub_btn = StyledButton("Copy Public")
        self.copy_pub_btn.clicked.connect(self.copy_public_key)
        self.copy_pub_btn.setEnabled(False)
        btn_layout.addWidget(self.copy_pub_btn)
        
        btn_layout.addStretch()
        main_layout.addLayout(btn_layout)
        
        # Export/Import
        export_group = QGroupBox("Export/Import Keys")
        export_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        export_layout = QHBoxLayout(export_group)
        
        self.export_btn = StyledButton("Export Keys...")
        self.export_btn.clicked.connect(self.export_keys)
        export_layout.addWidget(self.export_btn)
        
        self.import_btn = StyledButton("Import Keys...")
        self.import_btn.clicked.connect(self.import_keys)
        export_layout.addWidget(self.import_btn)
        
        main_layout.addWidget(export_group)
        
        # Initialize
        self.current_d = None
        self.current_Q = None
        self.on_curve_changed()
    
    def on_curve_changed(self):
        self.curve_info.setText(str(self.curve_combo.currentData()))
        self.current_d = None
        self.current_Q = None
        self.update_key_labels()
    
    def generate_keys(self):
        curve = self.curve_combo.currentData()
        self.current_d, self.current_Q = keygen(curve)
        self.update_key_labels()
    
    def update_key_labels(self):
        if self.current_d is not None and self.current_Q is not None:
            self.private_key_label.setText(str(self.current_d))
            self.public_key_label.setText(f"{self.current_Q}")
            self.copy_priv_btn.setEnabled(True)
            self.copy_pub_btn.setEnabled(True)
        else:
            self.private_key_label.setText("[Generate a key pair]")
            self.public_key_label.setText("[Generate]")
            self.copy_priv_btn.setEnabled(False)
            self.copy_pub_btn.setEnabled(False)
    
    def copy_private_key(self):
        QApplication.clipboard().setText(self.private_key_label.text())
    
    def copy_public_key(self):
        QApplication.clipboard().setText(self.public_key_label.text())
    
    def get_current_keys(self) -> Optional[Tuple[int, Point]]:
        return (self.current_d, self.current_Q) if self.current_d else None
    
    def get_current_curve(self) -> Curve:
        return self.curve_combo.currentData()
    
    def export_keys(self):
        if self.current_d is None:
            QMessageBox.warning(self, "No Keys", "Generate a key pair first!")
            return
        
        filename, _ = QFileDialog.getSaveFileName(
            self, "Save Keys", "", "JSON Files (*.json)"
        )
        if filename:
            curve = self.curve_combo.currentData()
            data = {
                "curve": {
                    "name": curve.name,
                    "a": curve.a,
                    "b": curve.b,
                    "p": curve.p,
                    "G": (curve.G.x, curve.G.y),
                    "n": curve.n
                },
                "keys": keys_to_dict(self.current_d, self.current_Q)
            }
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2)
            QMessageBox.information(self, "Success", "Keys exported successfully!")
    
    def import_keys(self):
        filename, _ = QFileDialog.getOpenFileName(
            self, "Load Keys", "", "JSON Files (*.json)"
        )
        if filename:
            try:
                with open(filename, 'r') as f:
                    data = json.load(f)
                
                c = data.get("curve", {})
                if c:
                    curve = Curve(
                        a=c["a"], b=c["b"], p=c["p"],
                        G=tuple(c["G"]), n=c["n"], name=c.get("name", "Imported")
                    )
                else:
                    curve = self.curve_combo.currentData()
                
                d, Q = keys_from_dict(data["keys"], curve)
                
                self.current_d = d
                self.current_Q = Q
                
                if curve != self.curve_combo.currentData():
                    for i in range(self.curve_combo.count()):
                        if self.curve_combo.itemText(i) == curve.name:
                            self.curve_combo.setCurrentIndex(i)
                            break
                
                self.update_key_labels()
                QMessageBox.information(self, "Success", "Keys imported successfully!")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to import keys: {e}")


class EncryptTab(QWidget):
    """Tab for encryption operations"""
    def __init__(self, parent=None):
        super().__init__(parent)
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(15, 15, 15, 15)
        
        # Curve selection
        curve_group = QGroupBox("Encryption Curve")
        curve_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        curve_layout = QHBoxLayout(curve_group)
        curve_layout.addWidget(QLabel("Curve:"))
        self.enc_curve_combo = QComboBox()
        for name, c in CURVES.items():
            self.enc_curve_combo.addItem(c.name, c)
        curve_layout.addWidget(self.enc_curve_combo)
        curve_layout.addStretch()
        main_layout.addWidget(curve_group)
        
        # Public key input
        pub_group = QGroupBox("Public Key (Q)")
        pub_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        pub_layout = QHBoxLayout(pub_group)
        pub_layout.addWidget(QLabel("Point:"))
        self.pub_point_widget = PointInputWidget()
        pub_layout.addWidget(self.pub_point_widget)
        main_layout.addWidget(pub_group)
        
        # Message input
        msg_group = QGroupBox("Message")
        msg_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        msg_layout = QVBoxLayout(msg_group)
        
        msg_layout.addWidget(QLabel("Enter message (text or point):"))
        self.msg_type_radio = QButtonGroup()
        self.msg_type_radio.setExclusive(True)
        text_radio = QRadioButton("Text")
        point_radio = QRadioButton("Point (X, Y)")
        text_radio.setChecked(True)
        self.msg_type_radio.addButton(text_radio, 0)
        self.msg_type_radio.addButton(point_radio, 1)
        
        text_hlayout = QHBoxLayout()
        self.msg_text_edit = QLineEdit()
        self.msg_text_edit.setPlaceholderText("Enter text to encrypt...")
        text_hlayout.addWidget(self.msg_text_edit)
        
        self.point_widget = PointInputWidget()
        
        type_layout = QVBoxLayout()
        type_layout.addWidget(text_radio)
        type_layout.addWidget(self.msg_text_edit)
        type_layout.addWidget(text_hlayout)
        type_layout.addWidget(point_radio)
        type_layout.addWidget(self.point_widget)
        
        msg_layout.addLayout(type_layout)
        main_layout.addWidget(msg_group)
        
        # Random k input (optional)
        k_group = QGroupBox("Random Value k (Optional)")
        k_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        k_layout = QHBoxLayout(k_group)
        k_layout.addWidget(QLabel("k:"))
        self.k_edit = QLineEdit()
        self.k_edit.setPlaceholderText("Leave empty for random")
        self.k_edit.setMaximumWidth(100)
        validator = QIntValidator(1, 999999999, self)
        self.k_edit.setValidator(validator)
        k_layout.addWidget(self.k_edit)
        k_layout.addStretch()
        main_layout.addWidget(k_group)
        
        # Encrypt button
        self.enc_button = StyledButton("Encrypt")
        self.enc_button.clicked.connect(self.encrypt_message)
        main_layout.addWidget(self.enc_button)
        
        # Ciphertext display
        ct_group = QGroupBox("Ciphertext")
        ct_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        ct_layout = QVBoxLayout(ct_group)
        
        self.ct_display = QTextEdit()
        self.ct_display.setReadOnly(True)
        self.ct_display.setMinimumHeight(100)
        ct_layout.addWidget(self.ct_display)
        
        self.export_ct_btn = StyledButton("Export Ciphertext...")
        self.export_ct_btn.clicked.connect(self.export_ciphertext)
        self.export_ct_btn.setEnabled(False)
        ct_layout.addWidget(self.export_ct_btn)
        
        main_layout.addWidget(ct_group)
        
        self.ciphertext = None
    
    def encrypt_message(self):
        curve = self.enc_curve_combo.currentData()
        pub_point = self.pub_point_widget.get_point(curve)
        
        if pub_point is None:
            QMessageBox.warning(self, "Invalid Public Key", "Enter a valid point on the curve!")
            return
        
        # Get message
        if self.msg_type_radio.checkedId() == 0:  # Text
            text = self.msg_text_edit.text()
            if not text:
                QMessageBox.warning(self, "Empty Message", "Enter a message to encrypt!")
                return
            try:
                self.ciphertext = encrypt_text(curve, pub_point, text)
                self.ct_display.setText(f"Message: {text}\nCiphertext: {ciphertext_to_dict(self.ciphertext)}")
            except ValueError as e:
                QMessageBox.critical(self, "Error", str(e))
                return
        else:  # Point
            point = self.point_widget.get_point(curve)
            if point is None:
                QMessageBox.warning(self, "Invalid Point", "Enter a valid point on the curve!")
                return
            k_text = self.k_edit.text().strip()
            k = int(k_text) if k_text else None
            try:
                C1, C2 = encrypt(curve, pub_point, point, k)
                self.ciphertext = [(C1, C2)]
                self.ct_display.setText(f"Point: {point}\nC1: {C1}, C2: {C2}")
            except ValueError as e:
                QMessageBox.critical(self, "Error", str(e))
                return
        
        self.export_ct_btn.setEnabled(True)
    
    def export_ciphertext(self):
        if self.ciphertext is None:
            return
        filename, _ = QFileDialog.getSaveFileName(
            self, "Save Ciphertext", "", "JSON Files (*.json)"
        )
        if filename:
            with open(filename, 'w') as f:
                json.dump(ciphertext_to_dict(self.ciphertext), f, indent=2)
            QMessageBox.information(self, "Success", "Ciphertext exported!")


class DecryptTab(QWidget):
    """Tab for decryption operations"""
    def __init__(self, parent=None):
        super().__init__(parent)
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(15, 15, 15, 15)
        
        # Curve selection
        curve_group = QGroupBox("Decryption Curve")
        curve_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        curve_layout = QHBoxLayout(curve_group)
        curve_layout.addWidget(QLabel("Curve:"))
        self.dec_curve_combo = QComboBox()
        for name, c in CURVES.items():
            self.dec_curve_combo.addItem(c.name, c)
        curve_layout.addWidget(self.dec_curve_combo)
        curve_layout.addStretch()
        main_layout.addWidget(curve_group)
        
        # Private key input
        priv_group = QGroupBox("Private Key (d)")
        priv_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        priv_layout = QHBoxLayout(priv_group)
        priv_layout.addWidget(QLabel("Private Key:"))
        self.d_edit = QLineEdit()
        self.d_edit.setPlaceholderText("Enter private key d...")
        self.d_edit.setValidator(QIntValidator(1, 999999999, self))
        priv_layout.addWidget(self.d_edit)
        main_layout.addWidget(priv_group)
        
        # Ciphertext input
        ct_group = QGroupBox("Ciphertext")
        ct_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        ct_layout = QVBoxLayout(ct_group)
        
        ct_layout.addWidget(QLabel("Load or enter ciphertext:"))
        
        self.ct_text_edit = QTextEdit()
        self.ct_text_edit.setPlaceholderText("Paste ciphertext JSON here...")
        self.ct_text_edit.setMinimumHeight(150)
        ct_layout.addWidget(self.ct_text_edit)
        
        ct_btns_layout = QHBoxLayout()
        self.load_ct_btn = StyledButton("Load from File")
        self.load_ct_btn.clicked.connect(self.load_ciphertext)
        ct_btns_layout.addWidget(self.load_ct_btn)
        
        ct_btns_layout.addStretch()
        ct_layout.addLayout(ct_btns_layout)
        
        main_layout.addWidget(ct_group)
        
        # Decrypt button
        self.dec_button = StyledButton("Decrypt")
        self.dec_button.clicked.connect(self.decrypt_message)
        main_layout.addWidget(self.dec_button)
        
        # Plaintext display
        pt_group = QGroupBox("Plaintext")
        pt_group.setStyleSheet("""
            QGroupBox { border: 1px solid #ddd; border-radius: 5px; padding: 10px; }
            QGroupBox::title { font-weight: bold; }
        """)
        pt_layout = QVBoxLayout(pt_group)
        
        self.pt_display = QTextEdit()
        self.pt_display.setReadOnly(True)
        pt_layout.addWidget(self.pt_display)
        
        self.copy_pt_btn = StyledButton("Copy to Clipboard")
        self.copy_pt_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.pt_display.toPlainText()))
        self.copy_pt_btn.setEnabled(False)
        pt_layout.addWidget(self.copy_pt_btn)
        
        main_layout.addWidget(pt_group)
        
        self.ciphertext = None
    
    def load_ciphertext(self):
        filename, _ = QFileDialog.getOpenFileName(
            self, "Load Ciphertext", "", "JSON Files (*.json)"
        )
        if filename:
            try:
                with open(filename, 'r') as f:
                    data = json.load(f)
                self.ct_text_edit.setText(json.dumps(data, indent=2))
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to load: {e}")
    
    def decrypt_message(self):
        try:
            d = int(self.d_edit.text().strip())
        except ValueError:
            QMessageBox.warning(self, "Invalid Key", "Enter a valid private key!")
            return
        
        curve = self.dec_curve_combo.currentData()
        
        # Load ciphertext
        try:
            ct_dict = json.loads(self.ct_text_edit.toPlainText())
            self.ciphertext = ciphertext_from_dict(ct_dict)
        except json.JSONDecodeError:
            QMessageBox.warning(self, "Invalid Ciphertext", "Enter valid JSON ciphertext!")
            return
        
        # Decrypt
        try:
            output = ""
            for C1, C2 in self.ciphertext:
                M = decrypt(curve, d, C1, C2)
                m = decode(curve, M)
                if m is not None and 0 <= m <= 127:
                    output += chr(m)
                else:
                    output += f"Point: {M}\n"
            
            self.pt_display.setText(output.strip())
            self.copy_pt_btn.setEnabled(True)
        except Exception as e:
            QMessageBox.critical(self, "Decryption Error", str(e))


class ECElGamalApp(QMainWindow):
    """Main application window"""
    def __init__(self):
        super().__init__()
        self.setWindowTitle("EC-ElGamal Encryption/Decryption Tool")
        self.setMinimumSize(700, 600)
        
        # Central widget with tabs
        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)
        
        # Create tabs
        self.keys_tab = KeysTab()
        self.encrypt_tab = EncryptTab()
        self.decrypt_tab = DecryptTab()
        
        self.tabs.addTab(self.keys_tab, "🔑 Keys")
        self.tabs.addTab(self.encrypt_tab, "🔒 Encrypt")
        self.tabs.addTab(self.decrypt_tab, "🔓 Decrypt")
        
        # Status bar
        self.statusBar().showMessage("Ready")
        
        # Menu bar
        self.create_menu()
    
    def create_menu(self):
        menu_bar = self.menuBar()
        
        file_menu = menu_bar.addMenu("File")
        
        save_action = QAction("Save State", self)
        save_action.triggered.connect(self.save_state)
        file_menu.addAction(save_action)
        
        exit_action = QAction("Exit", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        help_menu = menu_bar.addMenu("Help")
        
        about_action = QAction("About", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)
    
    def save_state(self):
        # Save current tab state
        QMessageBox.information(self, "Save State", "State saving would save current session data.")
    
    def show_about(self):
        QMessageBox.about(self, "About EC-ElGamal GUI",
            "<b>EC-ElGamal Encryption/Decryption Tool</b><br>"
            "A graphical interface for Elliptic Curve ElGamal cryptography<br><br>"
            "Features:<br>"
            "• Multiple curves (Toy, Text, secp256k1)<br>"
            "• Key generation and management<br>"
            "• Text and point encryption<br>"
            "• Ciphertext import/export<br>"
            "• Decryption with private key"
        )


def main():
    app = QApplication(sys.argv)
    
    # Set application style
    app.setStyle("Fusion")
    
    # Create and show main window
    window = ECElGamalApp()
    window.show()
    
    sys.exit(app.exec())


if __name__ == "__main__":
    main()