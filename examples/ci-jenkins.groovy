pipeline {
  agent any
  stages {
    stage('PRGuard') {
      steps { sh 'pip install -e . pytest && pytest -q' }
    }
  }
}
