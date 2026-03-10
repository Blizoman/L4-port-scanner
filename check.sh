#!/bin/bash

# Konfigurácia
DEST="student@localhost"
PORT="2222"
PASS="student4lab"
FILE="main.c"

echo "--- 📋 KROK 1: Kontrola VM ---"
nc -z localhost $PORT > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "[INFO] VM nebeží. Štartujem..."
    nix run --refresh "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#run-vm-qemu" > vm.log 2>&1 &
    
    # Čakanie na boot (max 60s)
    COUNTER=0
    while ! nc -z localhost $PORT; do   
      sleep 2
      COUNTER=$((COUNTER+2))
      echo -n "."
      if [ $COUNTER -gt 60 ]; then echo "❌ VM nenabehla!"; exit 1; fi
    done
    echo -e "\n[OK] VM nabehla."
    ssh-keygen -f "$HOME/.ssh/known_hosts" -R "[localhost]:2222" > /dev/null 2>&1
else
    echo "[OK] VM už beží."
fi

echo "--- 🚀 KROK 2: Nahrávam $FILE ---"
sshpass -p "$PASS" scp -P $PORT -o StrictHostKeyChecking=no "$FILE" $DEST:/home/student/
if [ $? -eq 0 ]; then echo "[OK] Súbor odoslaný."; else echo "❌ Chyba pri prenose!"; exit 1; fi

echo "--- 🔨 KROK 3: Kompilácia a test ---"
# Spustíme kompiláciu a chytíme výsledok
OUTPUT=$(sshpass -p "$PASS" ssh -p $PORT -o StrictHostKeyChecking=no $DEST << 'EOF'
    nix develop "git+https://git.fit.vutbr.cz/NESFIT/dev-envs.git#c" --command bash -c "gcc main.c -o projekt 2>&1 && ./projekt"
EOF
)

# Kontrola, či v SSH výstupe nie je chyba z gcc
if echo "$OUTPUT" | grep -iq "error:"; then
    echo "❌ KOMPILÁCIA ZLYHALA:"
    echo "----------------------"
    echo "$OUTPUT"
    echo "----------------------"
else
    echo "✅ VÝSLEDOK TESTU:"
    echo "----------------------"
    echo "$OUTPUT"
    echo "----------------------"
fi

echo "--- 🧹 KROK 4: Upratovanie (Shutdown VM) ---"
sshpass -p "$PASS" ssh -p $PORT -o StrictHostKeyChecking=no $DEST "sudo shutdown -h now" > /dev/null 2>&1
echo "[OK] VM sa vypína."

# Bonus: Premaže staré verzie z Nixu, aby ti nežral disk (toto môžeš raz za čas pustiť aj ručne)
nix-collect-garbage -d > /dev/null 2>&1