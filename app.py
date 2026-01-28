import streamlit as st
from zxcvbn import zxcvbn
import re

# Configuração da Página
st.set_page_config(page_title="Verificador de Senhas", layout="centered")

def verificar_compliance(senha):
    """Verifica regras rígidas (Política de Senhas)"""
    checks = {
        "min_chars": len(senha) >= 8,
        "tem_maiuscula": bool(re.search(r"[A-Z]", senha)),
        "tem_minuscula": bool(re.search(r"[a-z]", senha)),
        "tem_numero": bool(re.search(r"[0-9]", senha)),
        "tem_especial": bool(re.search(r"[!@#$%^&*(),.?\":{}|<>]", senha))
    }
    return checks

def main():
    st.title("Verificador de Senhas")
    st.markdown("Analise a força da sua senha com base em **regras de conformidade** e **entropia real**.")

    # --- ÁREA DE CONTEXTO (Opcional) ---
    with st.expander("⚙️ Configurações de Contexto (Opcional)"):
        st.write("O sistema usará isso para garantir que sua senha não contenha dados pessoais.")
        col1, col2 = st.columns(2)
        with col1:
            nome = st.text_input("Seu Nome")
        with col2:
            usuario = st.text_input("Usuário / Login")
        empresa = st.text_input("Nome da Empresa")
        
        # Cria lista de palavras proibidas baseada no contexto
        user_inputs = [x for x in [nome, usuario, empresa] if x]

    # --- CAMPO DE SENHA ---
    st.divider()
    senha = st.text_input("Digite a senha para análise:", type="password", help="Máximo 100 caracteres")

    if senha:
        # 1. Validação de Limite
        if len(senha) > 100:
            st.error("❌ A senha excede o limite de 100 caracteres.")
            return

        # 2. Análise Lógica
        resultado = zxcvbn(senha, user_inputs=user_inputs)
        compliance = verificar_compliance(senha)
        score = resultado['score'] # 0 a 4

        # --- EXIBIÇÃO VISUAL ---
        
        # Definição de Cores e Textos baseados no Score
        cores = ["red", "orange", "yellow", "lightgreen", "green"]
        textos = ["Muito Fraca 💀", "Fraca ⚠️", "Média 😐", "Forte 💪", "Muito Forte 🚀"]
        
        col_metric1, col_metric2 = st.columns([3, 1])
        
        with col_metric1:
            st.subheader(f"Nível: :{cores[score]}[{textos[score]}]")
            # Barra de progresso (converte 0-4 para 0-100)
            st.progress(score * 25)
        
        with col_metric2:
            tempo = resultado['crack_times_display']['offline_slow_hashing_1e4_per_second']
            st.metric("Tempo p/ quebrar", tempo)

        st.divider()

        # 3. Detalhes em Colunas
        c1, c2 = st.columns(2)

        with c1:
            st.markdown("### ✅ Requisitos Básicos")
            # Exibe checklist visual
            def check_icon(passed):
                return "✅" if passed else "❌"
            
            st.write(f"{check_icon(compliance['min_chars'])} Mínimo 8 caracteres")
            st.write(f"{check_icon(compliance['tem_maiuscula'])} Letra Maiúscula")
            st.write(f"{check_icon(compliance['tem_minuscula'])} Letra Minúscula")
            st.write(f"{check_icon(compliance['tem_numero'])} Números")
            st.write(f"{check_icon(compliance['tem_especial'])} Símbolos (!@#)")

        with c2:
            st.markdown("### 💡 Dicas de Melhoria")
            
            feedback = resultado['feedback']
            if feedback['warning']:
                st.warning(f"**Atenção:** {feedback['warning']}")
            
            if feedback['suggestions']:
                for sugestao in feedback['suggestions']:
                    st.info(f"• {sugestao}")
            
            if score == 4 and all(compliance.values()):
                st.success("Sua senha está excelente! 🎉")
            elif not feedback['suggestions'] and score < 4:
                st.write("Aumente o tamanho da senha para melhorar a nota.")

if __name__ == "__main__":
    main()