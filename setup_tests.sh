#!/bin/bash
# setup_tests.sh - Configuration complète des tests

echo "🔧 Configuration des tests PCAP..."

# Vérifie la structure
if [ ! -d "tests" ]; then
    echo "📁 Création du dossier tests/"
    mkdir tests
fi

# Copie les scripts si nécessaires
echo "📝 Copie des scripts de test..."

if [ ! -f "tests/generate_test_captures.py" ]; then
    echo "  → generate_test_captures.py"
    # Ici tu pourrais copier depuis un emplacement
    # ou afficher des instructions
    echo "  ❌ Le fichier n'existe pas, crée-le manuellement"
fi

# Active venv
if [ -d "env" ]; then
    echo "⚡ Activation de l'environnement virtuel..."
    source env/bin/activate
else
    echo "⚠️  Aucun venv trouvé. Crée-en un d'abord:"
    echo "   python3 -m venv env"
    exit 1
fi

# Va dans tests
cd tests

# Vérifie Scapy
echo "🔍 Vérification de Scapy..."
python3 -c "import scapy; print(f'✓ Scapy {scapy.__version__} installé')" || {
    echo "❌ Scapy non installé. Installation..."
    pip install scapy
}

# Génère les captures
echo "📊 Génération des captures PCAP..."
if [ -f "generate_test_captures.py" ]; then
    python3 generate_test_captures.py
else
    echo "❌ Fichier generate_test_captures.py non trouvé"
    echo "   Crée-le d'abord dans tests/"
fi

# Retour à la racine
cd ..

echo "✅ Configuration terminée!"
echo ""
echo "Pour tester:"
echo "  python ids_scapy.py --pcap tests/syn_flood.pcap"
echo "  cd tests && python analyze_all.py"